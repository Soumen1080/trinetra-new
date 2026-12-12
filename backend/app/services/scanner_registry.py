"""Worker-observed scanner readiness. Redis expiry prevents stale advertisements."""

import json
import os
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from app.models.enums import ScannerKind, ScanTargetKind

TARGETS = {
    ScanTargetKind.GIT_REPOSITORY: (
        ScannerKind.SOURCE,
        "SOURCE",
        "source",
        {"semgrep", "cbomkit"},
    ),
    ScanTargetKind.LOCAL_PATH: (
        ScannerKind.SOURCE,
        "SOURCE",
        "source",
        {"semgrep", "cbomkit"},
    ),
    ScanTargetKind.CONTAINER_IMAGE: (
        ScannerKind.CONTAINER,
        "CONTAINER",
        "container",
        {"syft"},
    ),
    ScanTargetKind.BINARY_FILE: (
        ScannerKind.BINARY,
        "BINARY",
        "binary",
        {"Ghidra", "binary-imports"},
    ),
    ScanTargetKind.NETWORK_ENDPOINT: (
        ScannerKind.NETWORK,
        "NETWORK",
        "egress",
        {"tls", "ssh"},
    ),
    ScanTargetKind.CLOUD_ACCOUNT: (
        ScannerKind.CLOUD_HSM,
        "CLOUDHSM",
        "cloudhsm",
        {"aws-kms", "gcp-kms", "azure-keyvault", "pkcs11"},
    ),
}
KEY = "trinetra:worker:scanner-readiness:v1"


def scanner_endpoint(kind):
    scanner, setting, _, _ = TARGETS[ScanTargetKind(kind)]
    return os.getenv(f"TRINETRA_{setting}_SCANNER_URL", ""), scanner


def _probe(url, identity, token):
    if not url:
        return [], "Scanner service is not configured."
    if len(token) < 32:
        return [], "Scanner credentials are missing."
    try:
        req = Request(
            url.rstrip("/") + "/internal/v1/readiness",
            headers={"Authorization": f"Bearer {token}"},
        )
        with urlopen(req, timeout=1.5) as response:
            data = json.loads(response.read(8192))
        if data["scanner"] != identity or not isinstance(data["engines"], list):
            raise ValueError
        return [e for e in data["engines"] if isinstance(e, str)], None
    except (URLError, OSError, ValueError, KeyError, TypeError):
        return [], "Worker could not verify scanner readiness or credentials."


def probe_targets():
    checked = datetime.now(UTC).isoformat()
    probes = {}
    rows = []
    for kind, (scanner, _, identity, required) in TARGETS.items():
        url, _ = scanner_endpoint(kind)
        if scanner not in probes:
            probes[scanner] = _probe(
                url, identity, os.getenv("TRINETRA_SCANNER_TOKEN", "")
            )
        engines, reason = probes[scanner]
        if not reason and not required.intersection(engines):
            reason = f"Requires an available engine or provider from {', '.join(sorted(required))}."
        if (
            not reason
            and kind == ScanTargetKind.GIT_REPOSITORY
            and not shutil.which("git")
        ):
            reason = "Git is missing from the worker."
        if not reason and kind in (ScanTargetKind.LOCAL_PATH, ScanTargetKind.BINARY_FILE):
            root = os.getenv("TRINETRA_LOCAL_ROOT")
            if not root or not Path(root).is_dir():
                reason = "Worker local input root is unavailable."
        approved = (
            {t for t in network_targets() if urlsplit(t).scheme in engines}
            if kind == ScanTargetKind.NETWORK_ENDPOINT
            else set()
        )
        if not reason and kind == ScanTargetKind.NETWORK_ENDPOINT and not approved:
            reason = "Configure approved endpoints before enabling network observations."
        rows.append(
            dict(
                kind=kind.value,
                scanner=scanner.value,
                available=not reason,
                reason=reason,
                engines=engines,
                checked_at=checked,
            )
        )
        if kind == ScanTargetKind.CONTAINER_IMAGE:
            rows[-1]["directory_enabled"] = bool(
                os.getenv("TRINETRA_LOCAL_ROOT")
                and Path(os.environ["TRINETRA_LOCAL_ROOT"]).is_dir()
                and "pki" in engines
            )
        if kind == ScanTargetKind.NETWORK_ENDPOINT:
            rows[-1]["approved_targets"] = sorted(approved)
    return rows


def network_targets():
    targets = set()
    for raw in os.getenv("TRINETRA_NETWORK_TARGETS", "").split(","):
        candidate = raw.strip()
        try:
            url = urlsplit(candidate)
            if (
                url.scheme in {"tls", "ssh"}
                and url.hostname
                and url.port
                and not (
                    url.path or url.query or url.fragment or url.username or url.password
                )
                and candidate == f"{url.scheme}://{url.netloc}"
                and "@" not in url.netloc
            ):
                targets.add(candidate)
        except ValueError:
            continue
    return targets


def valid_git_url(identifier: str) -> bool:
    """Never queue or persist repository credentials in a scan identifier."""
    try:
        url = urlsplit(identifier)
        return bool(
            url.scheme == "https" and url.hostname and url.port != 0
            and "@" not in url.netloc and not url.query and not url.fragment
            and not any(c.isspace() for c in identifier)
        )
    except ValueError:
        return False


def cloud_engine(identifier):
    if identifier == "hsm":
        return "pkcs11"
    if identifier == "azure":
        return "azure-keyvault"
    if re.fullmatch(r"aws(?::[a-z0-9-]+)?", identifier):
        return "aws-kms"
    if re.fullmatch(r"gcp:[a-z0-9-]+", identifier):
        return "gcp-kms"
    return None


def _redis():
    from redis import Redis

    return Redis.from_url(
        os.getenv("TRINETRA_CELERY_BROKER_URL", "redis://redis:6379/0"),
        socket_connect_timeout=1,
        socket_timeout=1,
    )


def publish_readiness():
    with _redis() as redis:
        redis.set(KEY, json.dumps(probe_targets()), ex=40)


def read_readiness():
    try:
        from redis import RedisError
    except ImportError:
        pass
    else:
        try:
            with _redis() as redis:
                value = redis.get(KEY)
            if value:
                return json.loads(value)
        except (RedisError, ValueError):
            pass
    return [
        dict(
            kind=k.value,
            scanner=v[0].value,
            available=False,
            engines=[],
            checked_at=None,
            reason="Waiting for current worker readiness.",
        )
        for k, v in TARGETS.items()
    ]
