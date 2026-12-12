"""Opt-in native integration checks. No registry, cloud account or remote host required."""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from app.models.tables import Artefact
from app.services.scan_orchestrator import execute_scan
from app.services.scanner_registry import TARGETS, probe_targets

from .discovery_fixtures import fixture_git, fixture_registry
from .test_phase8_api import _client, _headers

ROOT = Path(__file__).resolve().parents[3]
FIXTURES = ROOT / "tests" / "fixtures"
WINDOWS = os.name == "nt"


@pytest.fixture
def git_input(tmp_path, monkeypatch):
    with fixture_git(tmp_path, FIXTURES / "positive", monkeypatch) as git:
        yield git


@pytest.fixture
def image_input():
    with fixture_registry() as image:
        yield image


@pytest.fixture
def local_peers(tmp_path):
    exe = tmp_path / ("peers.exe" if WINDOWS else "peers")
    subprocess.run(
        ["go", "test", "-c", "-o", str(exe), "./egress/internal/engine"],
        cwd=ROOT / "scanners",
        check=True,
    )
    proc = subprocess.Popen(
        [str(exe), "-test.run=^TestLoopbackPeer$"],
        cwd=tmp_path,
        env={**os.environ, "TRINETRA_PEER_DIR": str(tmp_path)},
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    try:
        path = tmp_path / "addresses"
        deadline = time.monotonic() + 10
        while not path.exists() or not path.stat().st_size:
            assert proc.poll() is None and time.monotonic() < deadline
            time.sleep(0.05)
        yield path.read_text().split(",")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@pytest.mark.skipif(
    os.getenv("TRINETRA_NATIVE_TESTS") != "1", reason="requires Go, Semgrep, Syft and gcc"
)
@pytest.mark.parametrize(
    ("service", "kind", "identifier"),
    [
        ("egress", "network_endpoint", "loopback"),
        ("source", "git_repository", "pinned"),
        ("source", "local_path", "positive"),
        ("container", "container_image", "digest"),
        ("binary", "binary_file", "imports.exe"),
        ("cloudhsm", "cloud_account", "hsm"),
        ("container", "container_image", "directory:deployment"),
    ],
)
def test_native_discovery(tmp_path, monkeypatch, service, kind, identifier, request):
    # Never inherit deployment endpoints or account identity.
    for key in list(os.environ):
        if key.startswith(("TRINETRA_", "AWS_", "AZURE_", "GOOGLE_", "GCP_")):
            monkeypatch.delenv(key)
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    revision = None
    targets = [identifier]
    if kind == "git_repository":
        identifier, revision = request.getfixturevalue("git_input")
        targets = [identifier]
    elif identifier == "digest":
        identifier = request.getfixturevalue("image_input")
        monkeypatch.setenv("SYFT_REGISTRY_INSECURE_USE_HTTP", "true")
        targets = [identifier]
    elif service == "egress":
        targets = request.getfixturevalue("local_peers")
        identifier = targets[0]
        monkeypatch.setenv("TRINETRA_NETWORK_TARGETS", ",".join(targets))
        monkeypatch.setenv("TRINETRA_TLS_CA_FILE", str(tmp_path / "ca.pem"))
    elif service == "binary":
        subprocess.run(
            [
                "gcc",
                str(FIXTURES / "binary/imports.c"),
                "-o",
                str(inputs / identifier),
                "-ladvapi32" if WINDOWS else "-lcrypto",
            ],
            check=True,
        )
    elif service == "source":
        targets.append("negative")
        for corpus in targets:
            shutil.copytree(FIXTURES / corpus, inputs / corpus)
    elif service == "container":
        shutil.copytree(FIXTURES / "deployment", inputs / "deployment")
    exe = tmp_path / ("scanner.exe" if WINDOWS else "scanner")
    subprocess.run(
        ["go", "build", "-o", str(exe), f"./{service}/cmd"],
        cwd=ROOT / "scanners",
        check=True,
    )
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{sock.getsockname()[1]}"
    artifacts = tmp_path / "artifacts"
    for key, value in {
        "TRINETRA_LOCAL_ROOT": inputs,
        "TRINETRA_INPUT_ROOT": tmp_path / "staging",
        "TRINETRA_ARTIFACT_STORE": artifacts,
        "TRINETRA_SCANNER_ADDR": address,
        "TRINETRA_SCANNER_TOKEN": secrets.token_urlsafe(40),
        "TRINETRA_RULES_ROOT": ROOT / "rules",
        "TRINETRA_KNOWLEDGE_BASE": ROOT / "knowledge/crypto-libraries-2026.1.json",
        "TRINETRA_PKCS11_EXPORT": FIXTURES / "hsm/hsm-export.json",
        f"TRINETRA_{TARGETS[kind][1]}_SCANNER_URL": f"http://{address}",
        "SYFT_CHECK_FOR_APP_UPDATE": "false",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "NO_PROXY": "127.0.0.1,localhost",
    }.items():
        monkeypatch.setenv(key, str(value))
    client, factory, dispatcher = _client(tmp_path)
    client.app.state.scanner_readiness = probe_targets
    headers = _headers(client)
    payload = {"target_kind": kind, "target_identifier": identifier}
    if revision:
        payload["target_reference"] = revision
    process = subprocess.Popen(
        [str(exe)], cwd=tmp_path, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
    )
    try:
        deadline = time.monotonic() + 60
        while True:
            row = next(r for r in probe_targets() if r["kind"] == kind)
            if row["available"]:
                break
            assert process.poll() is None and time.monotonic() < deadline, row
            time.sleep(0.2)
        for target in targets:
            result = client.post(
                "/api/scans",
                headers=headers,
                json={**payload, "target_identifier": target},
            )
            assert result.status_code == 202, result.text
            scan_id = result.json()["id"]
            assert dispatcher.scan_ids[-1] == scan_id
            execute_scan(factory, scan_id)
            scan = client.get(f"/api/scans/{scan_id}", headers=headers).json()
            assert scan["status"] in {"partial", "succeeded"}, scan.get("errors")
            if revision:
                assert scan["coverage"]["resolved_revision"] == revision
            cbom = json.loads((artifacts / "cbom" / f"{scan_id}.json").read_bytes())
            assert cbom["bomFormat"] == "CycloneDX"
            with factory() as session:
                rows = list(
                    session.scalars(select(Artefact).where(Artefact.scan_id == scan_id))
                )
            inventory = client.get(f"/api/scans/{scan_id}/artefacts", headers=headers)
            assert inventory.status_code == 200 and inventory.json()["page"][
                "total"
            ] == len(rows), inventory.text[:300]
            print(
                service, target, scan["status"], len(rows), "findings", scan["coverage"]
            )
            if target == "negative":
                assert not rows
            elif service == "source":
                monkeypatch.syspath_prepend(str(ROOT / "scripts"))
                from benchmark_accuracy import (
                    EXPECTED,
                    EXPECTED_KEY_SIZES,
                    EXPECTED_MODES,
                )

                sites = {}
                observed = set()
                for row in rows:
                    site = row.location.replace(", line ", ":").replace(chr(92), "/")
                    sites[site] = row
                    observed.add((site, row.algorithm.lower().replace("-", "")))
                # Two sites deliberately exercise two different hashes on the same line.
                assert observed == set(EXPECTED.items()) | {
                    ("go/crypto_usage.go:20", "sha1"),
                    ("python/crypto_usage.py:32", "sha1"),
                }
                assert len(rows) == len(observed)
                for site, bits in EXPECTED_KEY_SIZES.items():
                    assert sites[site].key_size_bits == bits, site
                for site, mode in EXPECTED_MODES.items():
                    assert sites[site].mode.lower() == mode, site
                path = "/api/artefacts/" + sites["python/crypto_usage.py:16"].id
                context = client.patch(
                    path + "/context",
                    headers=headers,
                    json={
                        "data_classification": "confidential",
                        "business_criticality": "high",
                        "exposure": "internet",
                        "data_lifetime_years": 2,
                        "migration_time_years": 2,
                    },
                )
                assert context.status_code == 200, context.text[:500]
                trial = client.post(
                    path + "/what-if", headers=headers, json={"x_years": 12, "z_years": 8}
                )
                assert (
                    trial.json()["assessment"]["mosca"]["shortfall_years"] == 6
                ), trial.text[:400]
                assert (
                    client.get(path + "/mosca", headers=headers).json()["mosca"][
                        "x_years"
                    ]
                    == 2
                )
            elif service == "egress":
                if target.startswith("tls:"):
                    assert any(
                        r.type == "protocol" and r.detail_json["is_observed"]
                        for r in rows
                    )
                    assert any("MLKEM768" in r.name for r in rows)
                else:
                    assert len(rows) == 1 and rows[0].name == "ssh-ed25519"
                    assert scan["coverage"]["gaps"][0]["kind"] == "ssh_kex_unobserved"
            elif service == "cloudhsm":
                # Two modules and four private or secret keys. The public counterpart is excluded.
                assert len(rows) == 6
                assert scan["coverage"]["objects_inspected"] == 6
                assert any(
                    r.key_size_bits == 2048 and "payments-signing" in r.name for r in rows
                )
            elif service == "binary":
                assert len(rows) == 1
                assert ("CryptGenRandom" if WINDOWS else "EVP_sha256") in rows[0].name
            elif "@sha256:" in target:
                assert any(
                    "libssl3" in r.name and r.type == "library" and not r.algorithm
                    for r in rows
                )
            else:
                assert any("server.crt" in r.location for r in rows)
                assert any("nginx.conf" in r.location for r in rows)
    finally:
        process.terminate()
        process.wait(timeout=10)
    assert client.post("/api/scans", headers=headers, json=payload).status_code == 503
    assert client.post(f"/api/scans/{scan_id}/rescan", headers=headers).status_code == 503
