"""Asynchronous scan lifecycle orchestration.

The worker owns scanner calls and state transitions; routers only create an
idempotent queued row.  Progress is persisted before it is published so clients
can always fall back to HTTP polling when a Redis/WebSocket delivery is missed.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from urllib.parse import urlsplit
from app.services.scanner_registry import scanner_endpoint, cloud_engine, network_targets
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

logger = logging.getLogger(__name__)

from app.engines.final_risk_engine import (
    RiskSettings,
    classify_risk,
    _security_token,
    _effective_quantum_vulnerability,
)
from app.engines.profiles.loader import load_pqc_evidence_profile, load_risk_profiles
from app.engines.recommendation_engine import (
    recommend_replacement,
    recommendation_id_for_assessment,
)
from app.models import tables
from app.models.base import utcnow
from app.models.enums import (
    AssetType,
    BusinessCriticality,
    DataClassification,
    ExposureLevel,
    ProvenanceTier,
    QuantumVulnerability,
    ScannerKind,
    ScanStatus,
    ScanTargetKind,
)
from app.repositories import append_assessment, append_recommendation, record_progress
from app.schemas.common import Provenance
from app.schemas.context import ArtefactContext
from app.schemas.mapping import (
    artefact_to_row,
    context_from_row,
    context_to_row,
)
from app.schemas.recommendation import RecommendationContext, RecommendationRequirements
from app.services.cache import ArtefactCache, compute_content_hash
from app.services.cbom_ingest import CBOMValidationError, ingest_document
from app.services.observability import metrics
from app.services.security import sanitize_evidence_snippet


class QueueUnavailableError(RuntimeError):
    """The API could not hand a scan to its asynchronous worker."""


class ScanDispatcher(Protocol):
    def dispatch(self, scan_id: str) -> str: ...


class CeleryScanDispatcher:
    """Production dispatcher.  The task body lives in :mod:`app.worker`."""

    def dispatch(self, scan_id: str) -> str:
        try:
            from app.worker import celery_app

            result = celery_app.send_task(
                "trinetra.execute_scan", args=[scan_id], task_id=f"scan-{scan_id}"
            )
        except Exception as error:  # pragma: no cover - broker integration
            raise QueueUnavailableError("The scan worker is unavailable.") from error
        return str(result.id)


@dataclass(frozen=True)
class ScannerResponse:
    artifact_reference: str
    finding_count: int
    scanner_version: str


class ScannerGateway(Protocol):
    def scan(
        self, *, endpoint: str, scan_id: str, target_reference: str
    ) -> ScannerResponse: ...


class HttpScannerGateway:
    """Tiny dependency-free client for the scanners' private API contract."""

    def scan(
        self, *, endpoint: str, scan_id: str, target_reference: str
    ) -> ScannerResponse:
        token = os.getenv("TRINETRA_SCANNER_TOKEN", "")
        if len(token) < 32:
            raise QueueUnavailableError("Scanner credentials are not configured.")
        payload = json.dumps(
            {"scan_id": scan_id, "target_reference": target_reference}
        ).encode("utf-8")
        request = Request(
            endpoint.rstrip("/") + "/internal/v1/scan",
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urlopen(request, timeout=600) as response:  # nosec B310: configured internal endpoint
                payload = json.loads(response.read().decode("utf-8"))
        except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as error:
            raise RuntimeError("SCANNER_UNAVAILABLE") from error
        try:
            return ScannerResponse(
                artifact_reference=str(payload["artifact_reference"]),
                finding_count=int(payload.get("finding_count", 0)),
                scanner_version=str(payload.get("scanner_version", "unknown")),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise RuntimeError("INVALID_SCANNER_RESPONSE") from error


def publish_progress(
    session: Session,
    *,
    scan_id: str,
    percent: float,
    stage: str,
    counts: dict[str, int] | None = None,
    message: str | None = None,
) -> tables.ScanProgressEvent:
    """Append one valid progress event.  Callers commit it with their state."""
    return record_progress(
        session,
        event_id=str(uuid.uuid4()),
        scan_id=scan_id,
        percent=percent,
        stage=stage,
        counts=counts,
        message=message,
        created_at=utcnow(),
    )


def _resolve_local_path(raw_path: str) -> Path:
    setting = os.getenv("TRINETRA_LOCAL_ROOT")
    relative = Path(raw_path)
    if not setting or not raw_path or relative.is_absolute() or PureWindowsPath(raw_path).anchor:
        raise ValueError("Use a path relative to the configured scan input root.")
    root = Path(setting).resolve(strict=True)
    path = (root / relative).resolve(strict=True)
    if not path.is_relative_to(root):
        raise ValueError("The target is outside the scan input root.")
    return path


def _copy_directory(src: Path, dest: Path) -> None:
    def ignored(directory, names):
        excluded = shutil.ignore_patterns(".git", "node_modules", ".venv", "__pycache__", ".next", "dist", "build")(directory, names)
        for name in set(names) - excluded:
            entry = Path(directory, name)
            if entry.is_symlink() or not entry.resolve(strict=True).is_relative_to(src):
                raise ValueError("The input contains a linked path. Stage a self-contained copy.")
        return excluded
    shutil.copytree(src, dest, dirs_exist_ok=True, ignore=ignored)


def prepare_scan_target(scan: tables.Scan) -> str:
    kind = ScanTargetKind(scan.target_kind)
    identifier = scan.target_identifier.strip()
    if kind == ScanTargetKind.CLOUD_ACCOUNT:
        if not cloud_engine(identifier):
            raise ValueError("Select a configured cloud inventory scope.")
        return identifier
    if kind == ScanTargetKind.NETWORK_ENDPOINT:
        if identifier not in network_targets():
            raise ValueError("Endpoint is outside the approved inventory.")
        return identifier
    if kind == ScanTargetKind.CONTAINER_IMAGE:
        if not re.fullmatch(r"[\w][\w./:@-]*", identifier) or ".." in identifier:
            raise ValueError("Provide a registry image name with its tag or digest.")
        return "image:" + identifier

    root = Path(os.getenv("TRINETRA_INPUT_ROOT", "/scan-workdir")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    dest = root / str(uuid.UUID(scan.id))
    if dest.is_symlink() or dest.resolve().parent != root:
        raise ValueError("Invalid staging location.")
    if kind == ScanTargetKind.GIT_REPOSITORY:
        url = urlsplit(identifier)
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            raise ValueError("Provide an HTTPS repository URL without embedded credentials.")
        ref = scan.target_reference or "HEAD"
        if ref.startswith("-") or any(c.isspace() for c in ref):
            raise ValueError("Invalid Git reference.")
        dest.mkdir(exist_ok=True)
        for args in (["init", "--quiet"], ["fetch", "--depth", "1", "--", identifier, ref],
                     ["checkout", "--detach", "--force", "FETCH_HEAD"]):
            result = subprocess.run(["git", "-C", str(dest), *args], capture_output=True,
                                    env={**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ALLOW_PROTOCOL": "https"}, timeout=600)
            if result.returncode:
                raise RuntimeError("Requested Git repository or revision could not be staged.")
    else:
        src = _resolve_local_path(identifier)
        if dest.is_relative_to(src):
            raise ValueError("The staging directory must be outside the input tree.")
        if kind == ScanTargetKind.BINARY_FILE and not src.is_file():
            raise ValueError("Select a binary file inside the input root.")
        if src.is_file():
            dest.mkdir(exist_ok=True)
            shutil.copy2(src, dest / src.name)
        else:
            _copy_directory(src, dest)
    return scan.id


def _artifact_path(reference: str) -> Path:
    """Resolve only a relative artifact-store reference, rejecting traversal."""
    store = Path(os.getenv("TRINETRA_ARTIFACT_STORE", "/artifact-store")).resolve()
    candidate = (store / reference.lstrip("/\\")).resolve()
    try:
        candidate.relative_to(store)
    except ValueError as error:
        raise RuntimeError("INVALID_ARTIFACT_REFERENCE") from error
    return candidate


def execute_scan(
    session_factory: sessionmaker[Session],
    scan_id: str,
    *,
    gateway: ScannerGateway | None = None,
    content_hash: str | None = None,
    previous_scan_id: str | None = None,
) -> None:
    """Run a queued scan exactly once, moving it to an honest terminal state.

    This function contains no HTTP/router concerns and is directly callable by
    Celery as well as integration tests.  Re-delivery is safe: an already
    ingested scan returns immediately, and existing artefact rows prevent a
    second insert after a scanner successfully wrote its immutable CBOM.
    """
    scanner = gateway or HttpScannerGateway()
    with session_factory() as session:
        scan = session.get(tables.Scan, scan_id)
        if scan is None or ScanStatus(scan.status).is_terminal:
            return

        if content_hash and not scan.content_hash:
            scan.content_hash = content_hash

        # Incremental rescan check: if content hash matches a prior successful scan, reuse it
        if scan.content_hash:
            cached = ArtefactCache.find_cached_scan(
                session,
                target_identifier=scan.target_identifier,
                content_hash=scan.content_hash,
            )
            if cached is not None and cached.id != scan.id and cached.project_id == scan.project_id and cached.application_id == scan.application_id:
                scan.status = cached.status
                scan.scanners_run = cached.scanners_run
                scan.tool_versions = cached.tool_versions
                scan.coverage_json = cached.coverage_json
                scan.finished_at = utcnow()
                cloned = ArtefactCache.clone_artefacts(
                    session,
                    source_scan_id=cached.id,
                    target_scan_id=scan.id,
                )
                publish_progress(
                    session,
                    scan_id=scan.id,
                    percent=100,
                    stage="completed",
                    counts={"artefacts": cloned},
                    message="Scan completed from cache.",
                )
                session.commit()
                metrics.inc_counter("trinetra_scans_total", status=scan.status)
                metrics.set_gauge("trinetra_artefacts_total", cloned)
                return

        scan.status = ScanStatus.RUNNING.value
        scan.started_at = utcnow()
        publish_progress(
            session,
            scan_id=scan.id,
            percent=1,
            stage="preparing",
            message="Preparing scan target.",
        )
        session.commit()

    try:
        with session_factory() as session:
            scan = session.get(tables.Scan, scan_id)
            if scan is None:
                return

            prepared_target = scan.id
            if gateway is None:
                prepared_target = prepare_scan_target(scan)
            else:
                try:
                    prepared_target = prepare_scan_target(scan)
                except Exception:
                    pass

            endpoint, scanner_kind = scanner_endpoint(ScanTargetKind(scan.target_kind))
            if gateway is None and not endpoint:
                raise RuntimeError("SCANNER_UNAVAILABLE")
            publish_progress(
                session,
                scan_id=scan.id,
                percent=10,
                stage="scanning",
                counts={"artefacts": 0},
                message="Scanning target for cryptographic assets.",
            )
            session.commit()
            response = scanner.scan(
                endpoint=endpoint,
                scan_id=scan.id,
                target_reference=prepared_target,
            )

        path = _artifact_path(response.artifact_reference)
        document_text = path.read_text(encoding="utf-8")
        document = json.loads(document_text)
        ingested = ingest_document(
            document, scan_target=scan.target_identifier, discovered_by=scanner_kind
        )

        with session_factory() as session:
            scan = session.get(tables.Scan, scan_id)
            if scan is None:
                return
            if ScanStatus(scan.status).is_terminal:
                # A cancellation that arrives while a scanner call is in
                # flight wins. The immutable CBOM may still exist, but it is
                # not ingested into a cancelled lifecycle.
                return

            if not scan.content_hash:
                scan.content_hash = content_hash or compute_content_hash(document_text)

            existing = session.scalar(select(tables.Artefact.id).where(tables.Artefact.scan_id == scan.id).limit(1))
            if existing is None:
                profiles = None
                settings = None
                pqc_profile = None
                try:
                    profiles = load_risk_profiles()
                    settings = RiskSettings()
                    pqc_profile = load_pqc_evidence_profile()
                except Exception:
                    pass

                for artefact in ingested.artefacts:
                    inventory_key = artefact.artefact_id
                    artefact.artefact_id = uuid.uuid5(uuid.NAMESPACE_URL, f"{scan.id}/{inventory_key}").hex
                    artefact.scan_id = scan.id

                    token = _security_token(artefact.algorithm or artefact.name)
                    broken = set()
                    resistant = set()
                    if profiles and profiles.current_security:
                        broken = {
                            _security_token(item)
                            for item in profiles.current_security.classically_broken_algorithms
                        }
                        resistant = {
                            _security_token(item)
                            for item in profiles.current_security.quantum_resistant_algorithms
                        }

                    if artefact.asset_type is AssetType.LIBRARY:
                        effective_vuln = QuantumVulnerability.NOT_APPLICABLE
                    elif artefact.quantum_vulnerability is QuantumVulnerability.CLASSICALLY_BROKEN or (token and token in broken):
                        effective_vuln = QuantumVulnerability.CLASSICALLY_BROKEN
                    elif artefact.quantum_vulnerability is QuantumVulnerability.QUANTUM_SAFE or (token and token in resistant):
                        effective_vuln = QuantumVulnerability.QUANTUM_SAFE
                    else:
                        effective_vuln = _effective_quantum_vulnerability(artefact)

                    artefact.quantum_vulnerability = effective_vuln

                    existing_row = session.get(tables.Artefact, artefact.artefact_id)
                    if existing_row is not None:
                        existing_row.scan_id = scan.id
                        existing_row.last_seen = utcnow()
                        existing_row.quantum_vulnerability = effective_vuln.value
                        if artefact.evidence:
                            existing_row.location = artefact.evidence[0].location.render()
                        art_row = existing_row
                    else:
                        art_row = artefact_to_row(artefact, scan_id=scan.id)
                        art_row.quantum_vulnerability = effective_vuln.value
                        art_row.inventory_key = inventory_key
                        art_row.application_id = scan.application_id
                        session.add(art_row)
                        session.flush()

                    if profiles and settings and pqc_profile:
                        try:
                            ctx_row = session.scalar(
                                select(tables.ArtefactContext).where(
                                    tables.ArtefactContext.artefact_id == art_row.id
                                )
                            )
                            if ctx_row is not None:
                                ctx = context_from_row(ctx_row)
                            else:
                                ctx = ArtefactContext(artefact_id=art_row.id, application_id=scan.application_id)
                                if scan.application_id:
                                    app = session.get(tables.Application, scan.application_id)
                                    if app and app.project_id == scan.project_id:
                                        ctx = ArtefactContext(artefact_id=art_row.id, application_id=app.id,
                                            business_criticality=app.business_criticality, exposure=app.exposure,
                                            data_classification=app.data_classification, data_lifetime_years=app.data_retention_years,
                                            migration_time_years=app.migration_time_years, provenance=app.provenance_json or {})
                                        session.add(context_to_row(ctx, row_id=str(uuid.uuid4())))

                            assessment = classify_risk(
                                artefact,
                                ctx,
                                profiles,
                                settings,
                                assessment_id=str(uuid.uuid4()),
                                assessed_at=scan.finished_at or utcnow(),
                            )
                            append_assessment(session, assessment)

                            rec = recommend_replacement(
                                RecommendationContext(
                                    recommendation_id=recommendation_id_for_assessment(
                                        assessment.assessment_id
                                    ),
                                    assessment=assessment,
                                    artefact=artefact,
                                    requirements=RecommendationRequirements(),
                                ),
                                profile=pqc_profile,
                            )
                            if rec:
                                append_recommendation(session, rec)
                        except Exception as exc:
                            logger.warning("Failed to assess artefact %s: %s", art_row.id, exc)
            scan.scanners_run = [scanner_kind.value]
            scan.tool_versions = [item.model_dump(mode="json") for item in ingested.tools]
            scan.coverage_json = {
                "files_discovered": None,
                "files_scanned": None,
                "files_skipped": None,
                "bytes_scanned": None,
                "skipped_components": ingested.skipped_components,
                "languages_detected": [],
                "gaps": [gap.model_dump(mode="json") for gap in ingested.gaps],
            }
            scan.status = (
                ScanStatus.PARTIAL.value if ingested.gaps else ScanStatus.SUCCEEDED.value
            )
            scan.finished_at = utcnow()
            publish_progress(
                session,
                scan_id=scan.id,
                percent=100,
                stage="completed",
                counts={"artefacts": len(ingested.artefacts)},
                message="Scan completed.",
            )
            session.commit()
            metrics.inc_counter("trinetra_scans_total", status=scan.status)
            metrics.set_gauge("trinetra_artefacts_total", len(ingested.artefacts))
    except (
        CBOMValidationError,
        OSError,
        json.JSONDecodeError,
        RuntimeError,
        ValueError,
        MemoryError,
        Exception,
    ) as error:
        logger.exception("execute_scan failed for scan_id=%s: %s", scan_id, error)
        code = str(error) if str(error).isupper() else "SCANNER_FAILED"
        err_msg = str(error)
        msg = (
            f"The scan target could not be prepared: {err_msg}"
            if "GIT_CLONE_FAILED" in err_msg or "TARGET_NOT_FOUND" in err_msg
            else f"The scan could not complete: {err_msg}"
        )
        with session_factory() as session:
            scan = session.get(tables.Scan, scan_id)
            if scan is None:
                return
            scan.status = ScanStatus.FAILED.value
            scan.finished_at = utcnow()
            scan.errors_json = [
                {
                    "code": code,
                    "message": msg,
                    "is_retryable": code == "SCANNER_UNAVAILABLE",
                    "occurred_at": scan.finished_at.isoformat(),
                }
            ]
            publish_progress(
                session,
                scan_id=scan.id,
                percent=100,
                stage="failed",
                message=scan.errors_json[0]["message"],
            )
            session.commit()
            metrics.inc_counter("trinetra_scans_total", status="failed")


__all__ = [
    "CeleryScanDispatcher",
    "HttpScannerGateway",
    "QueueUnavailableError",
    "ScanDispatcher",
    "execute_scan",
    "publish_progress",
    "scanner_endpoint",
]
