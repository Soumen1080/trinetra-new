"""Remove scan-owned records and generated files, preserving shared inventory work."""

import os
import shutil
from pathlib import Path
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models.tables import Artefact, DependencyEdge, MigrationWork, Report, Scan


def _update_work(session: Session, scan: Scan) -> None:
    keys = {item.inventory_key or item.id for item in scan.artefacts}
    work = session.scalars(
        select(MigrationWork).where(MigrationWork.project_id == scan.project_id)
    )
    for item in work:
        details = dict(item.details)
        if item.inventory_key in keys:
            survivor = session.scalar(
                select(Scan.id).join(Artefact).where(
                    Scan.project_id == scan.project_id,
                    Scan.id != scan.id,
                    Artefact.inventory_key == item.inventory_key,
                ).order_by(Scan.created_at).limit(1)
            )
            if not survivor:
                session.delete(item)
                continue
            if details.get("source_scan_id") == scan.id:
                details["source_scan_id"] = survivor
                details["followup_scan_id"] = None
        if details.get("followup_scan_id") == scan.id:
            details["followup_scan_id"] = None
        if details != item.details:
            if details.get("status") == "complete":
                details["status"] = "in_progress"
            item.details = details
            item.version += 1


def remove_scan(session: Session, scan: Scan, report_store: Path) -> None:
    scan_id = scan.id
    _update_work(session, scan)
    reports = session.execute(
        select(Report.id, Report.format).where(Report.scan_id == scan_id)
    ).all()
    for model in (Report, DependencyEdge):
        session.execute(delete(model).where(model.scan_id == scan_id))
    # ORM cascades include findings, reviews, contexts, assessments and progress.
    session.delete(scan)
    session.flush()

    # Derive paths only from generated names, never the target or stored paths.
    for report_id, fmt in reports:
        name = f"{report_id}.{fmt}"
        if Path(name).name == name:
            (report_store / name).unlink(missing_ok=True)
    try:
        if str(UUID(scan_id)) != scan_id:
            return
    except ValueError:
        return  # Legacy demo records have no staged input.
    artifacts = Path(os.getenv("TRINETRA_ARTIFACT_STORE", "/artifact-store")).resolve()
    cbom = artifacts / "cbom"
    if cbom.resolve() == cbom:
        (cbom / f"{scan_id}.json").unlink(missing_ok=True)
    root = Path(os.getenv("TRINETRA_INPUT_ROOT", "/scan-workdir")).resolve()
    staged = root / scan_id
    if staged.is_symlink():
        staged.unlink()
    elif staged.is_dir() and staged.resolve() == staged:
        shutil.rmtree(staged)
