"""Deployment and workflow policies shared by the scan UI and worker."""

import uuid
from datetime import timedelta

import pytest

from app.models.base import utcnow
from app.models import tables
from app.models.tables import Scan
from app.services import scanner_registry
from app.services.scan_orchestrator import prepare_scan_target

from .test_phase8_api import _client, _headers
from .test_risk_endpoints import _client as seeded_client


def test_availability_loss_blocks_new_work_but_preserves_replay(tmp_path):
    client, _, dispatcher = _client(tmp_path)
    headers = _headers(client)
    payload = {
        "target_kind": "git_repository",
        "target_identifier": "https://fixture.invalid/project",
    }
    rejected = client.post("/api/scans", headers=headers, json={
        **payload, "target_identifier": "https://name:discard-me@fixture.invalid/repo"
    })
    assert rejected.status_code == 422 and "discard-me" not in rejected.text
    assert dispatcher.scan_ids == []
    once = {**headers, "Idempotency-Key": "once"}
    accepted = client.post("/api/scans", headers=once, json=payload)
    assert accepted.status_code == 202
    scan_id = accepted.json()["id"]
    client.app.state.scanner_readiness = lambda: []
    assert client.post("/api/scans", headers=headers, json=payload).status_code == 503
    assert client.post(f"/api/scans/{scan_id}/rescan", headers=headers).status_code == 503
    assert client.post("/api/scans", headers=once, json=payload).json()["id"] == scan_id
    assert dispatcher.scan_ids == [scan_id]


def test_readiness_checks_required_engines_provider_and_approved_protocol(
    monkeypatch, tmp_path
):
    client, _, dispatcher = _client(tmp_path)
    headers = _headers(client)
    monkeypatch.setenv(
        "TRINETRA_NETWORK_TARGETS", "invalid,ssh://localhost:2222,tls://localhost:443"
    )
    monkeypatch.delenv("TRINETRA_LOCAL_ROOT", raising=False)
    monkeypatch.setattr(
        scanner_registry,
        "_probe",
        lambda url, identity, token: (
            {
                "source": ["semgrep"],
                "egress": ["tls"],
                "binary": ["Presidio"],
                "cloudhsm": ["pkcs11"],
                "container": ["pki"],
            }[identity],
            None,
        ),
    )
    client.app.state.scanner_readiness = scanner_registry.probe_targets
    rows = client.get("/api/scans/capabilities", headers=headers).json()["targets"]
    assert {r["kind"] for r in rows if r["available"]} == {
        "git_repository",
        "network_endpoint",
        "cloud_account",
    }
    assert next(r for r in rows if r["kind"] == "network_endpoint")[
        "approved_targets"
    ] == ["tls://localhost:443"]
    assert all(r["reason"] and r["checked_at"] for r in rows if not r["available"])
    for kind, address in [
        ("network_endpoint", "ssh://localhost:2222"),
        ("cloud_account", "azure"),
    ]:
        response = client.post(
            "/api/scans",
            headers=headers,
            json={"target_kind": kind, "target_identifier": address},
        )
        assert response.status_code == 422
    assert not dispatcher.scan_ids


def test_local_input_cannot_escape_root(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    (tmp_path / "outside").write_text("outside")
    monkeypatch.setenv("TRINETRA_LOCAL_ROOT", str(root))
    monkeypatch.setenv("TRINETRA_INPUT_ROOT", str(tmp_path / "stage"))
    for value in ("../outside", str(tmp_path / "outside"), "C:/absolute"):
        scan = Scan(
            id=str(uuid.uuid4()), target_kind="local_path", target_identifier=value
        )
        with pytest.raises(ValueError):
            prepare_scan_target(scan)


def test_plan_versioning_and_same_system_followup(tmp_path):
    client, factory, _ = seeded_client(tmp_path)
    headers = _headers(client)
    route = "/api/migration/plan/art-1"
    details = {
        "owner": "Payments",
        "target_system": "Gateway",
        "replacement": "Candidate",
        "rollback": "Restore previous configuration",
        "effort": "One day based on staging",
        "compatibility_test": "Test both peers",
    }
    assert client.put(route, headers=headers, json=details).json()["version"] == 1
    assert client.put(route, headers=headers, json=details).status_code == 409
    saved = client.get("/api/migration/plan", headers=headers).json()["items"][0]
    assert saved["source_scan_id"] == "scan-1" and saved["owner"] == "Payments"
    completion = dict(
        details,
        version=1,
        status="complete",
        followup_scan_id="follow",
        compatibility_result="passed",
    )
    assert client.put(route, headers=headers, json=completion).status_code == 422
    completion["evidence"] = "Test run 12"
    with factory() as session:
        original = session.get(Scan, "scan-1")
        session.add(
            Scan(
                id="follow",
                project_id=original.project_id,
                target_identifier="other",
                target_kind=original.target_kind,
                status="succeeded",
                created_at=utcnow() + timedelta(seconds=1),
            )
        )
        session.commit()
    assert client.put(route, headers=headers, json=completion).status_code == 422
    with factory() as session:
        session.get(Scan, "follow").target_identifier = session.get(
            Scan, "scan-1"
        ).target_identifier
        session.commit()
    assert client.put(route, headers=headers, json=completion).status_code == 200
    assert (
        client.get("/api/migration/plan", headers=headers).json()["items"][0]["status"]
        == "complete"
    )
    assert client.delete("/api/scans/follow", headers=headers).status_code == 204
    item = client.get("/api/migration/plan", headers=headers).json()["items"][0]
    assert item["status"] == "in_progress" and not item["followup_scan_id"]
    assert client.delete("/api/scans/scan-1", headers=headers).status_code == 204
    with factory() as session:
        for model in (tables.Artefact, tables.ArtefactContext, tables.RiskAssessment,
                      tables.MigrationWork):
            assert session.query(model).count() == 0


def test_delete_preserves_work_shared_with_a_rescan(tmp_path):
    client, factory, _ = seeded_client(tmp_path)
    with factory() as session:
        original = session.get(Scan, "scan-1")
        session.add(Scan(id="rescan", project_id=original.project_id,
                         target_identifier=original.target_identifier, status="succeeded"))
        session.flush()
        session.get(tables.Artefact, "art-1").inventory_key = "shared"
        survivor = session.get(tables.Artefact, "art-2")
        survivor.scan_id = "rescan"
        survivor.inventory_key = "shared"
        session.add(tables.MigrationWork(
            project_id=original.project_id, inventory_key="shared", version=1,
            details={"source_scan_id": original.id, "owner": "Payments"},
        ))
        session.add(tables.DependencyEdge(
            id="edge", scan_id=original.id, source_id="app-1", target_id="art-1",
            source_kind="application", target_kind="algorithm", relation="uses",
        ))
        session.commit()
    assert client.delete("/api/scans/scan-1", headers=_headers(client)).status_code == 204
    with factory() as session:
        item = session.get(tables.MigrationWork, ("project-1", "shared"))
        assert item.details["source_scan_id"] == "rescan"
        assert item.details["owner"] == "Payments" and item.version == 2
        assert session.get(tables.DependencyEdge, "edge") is None
        assert session.get(tables.Artefact, "art-2").scan_id == "rescan"


def test_delete_only_finished_scan_and_its_generated_files(tmp_path, monkeypatch):
    client, factory, _ = _client(tmp_path)
    headers = _headers(client)
    monkeypatch.setenv("TRINETRA_INPUT_ROOT", str(tmp_path / "inputs"))
    monkeypatch.setenv("TRINETRA_ARTIFACT_STORE", str(tmp_path / "artifacts"))
    result = client.post("/api/scans", headers=headers, json={
        "target_kind": "git_repository",
        "target_identifier": "https://fixture.invalid/repo",
    })
    scan_id = result.json()["id"]
    route = f"/api/scans/{scan_id}"
    staged = tmp_path / "inputs" / scan_id / "repo.py"
    original = tmp_path / "inputs" / "original.py"
    cbom = tmp_path / "artifacts" / "cbom" / f"{scan_id}.json"
    report_id = str(uuid.uuid4())
    report = tmp_path / "reports" / f"{report_id}.json"
    for path in (staged, original, cbom, report):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture")
    assert client.delete(route, headers=headers).status_code == 409
    assert staged.exists()
    with factory() as session:
        session.get(Scan, scan_id).status = "succeeded"
        session.add(tables.Report(id=report_id, scan_id=scan_id, format="json",
                                  storage_path=str(original)))
        session.commit()
    assert client.delete(route, headers=headers).status_code == 204
    assert client.delete(route, headers=headers).status_code == 404
    assert original.exists()
    assert not any(path.exists() for path in (staged.parent, cbom, report))
    with factory() as session:
        assert session.get(tables.Report, report_id) is None
        assert session.query(tables.ScanProgressEvent).count() == 0
