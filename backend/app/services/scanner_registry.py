"""Worker-observed scanner readiness. Redis expiry prevents stale advertisements."""

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

from app.models.enums import ScannerKind, ScanTargetKind


TARGETS = {
    ScanTargetKind.GIT_REPOSITORY: (ScannerKind.SOURCE, "SOURCE", "source", {"semgrep", "cbomkit"}),
    ScanTargetKind.LOCAL_PATH: (ScannerKind.SOURCE, "SOURCE", "source", {"semgrep", "cbomkit"}),
    ScanTargetKind.CONTAINER_IMAGE: (ScannerKind.CONTAINER, "CONTAINER", "container", {"syft"}),
    ScanTargetKind.BINARY_FILE: (ScannerKind.BINARY, "BINARY", "binary", {"Ghidra", "elf-imports"}),
    ScanTargetKind.NETWORK_ENDPOINT: (ScannerKind.NETWORK, "NETWORK", "egress", {"tls", "ssh"}),
    ScanTargetKind.CLOUD_ACCOUNT: (ScannerKind.CLOUD_HSM, "CLOUDHSM", "cloudhsm", {"aws-kms", "gcp-kms", "azure-keyvault", "pkcs11"}),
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
        req = Request(url.rstrip("/") + "/internal/v1/readiness",
                      headers={"Authorization": f"Bearer {token}"})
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
            probes[scanner] = _probe(url, identity, os.getenv("TRINETRA_SCANNER_TOKEN", ""))
        engines, reason = probes[scanner]
        if not reason and not required.intersection(engines):
            reason = "Required detection engine or provider configuration is missing."
        if not reason and kind in (ScanTargetKind.LOCAL_PATH, ScanTargetKind.BINARY_FILE):
            root = os.getenv("TRINETRA_LOCAL_ROOT")
            if not root or not Path(root).is_dir():
                reason = "Worker local input root is unavailable."
        if not reason and kind == ScanTargetKind.NETWORK_ENDPOINT and not network_targets():
            reason = "Configure approved endpoints before enabling network observations."
        rows.append(dict(kind=kind.value, scanner=scanner.value, available=not reason,
                         reason=reason, engines=engines, checked_at=checked))
        if kind == ScanTargetKind.NETWORK_ENDPOINT:
            rows[-1]["approved_targets"] = sorted(network_targets())
    return rows


def network_targets():
    return {s.strip() for s in os.getenv("TRINETRA_NETWORK_TARGETS", "").split(",") if s.strip()}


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
    return Redis.from_url(os.getenv("TRINETRA_CELERY_BROKER_URL", "redis://redis:6379/0"),
                          socket_connect_timeout=1, socket_timeout=1)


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
    return [dict(kind=k.value, scanner=v[0].value, available=False, engines=[],
                 checked_at=None, reason="Waiting for current worker readiness.")
            for k, v in TARGETS.items()]
