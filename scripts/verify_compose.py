"""Run fixture-only UI → Redis → Celery → Go → Explorer checks in a fresh Compose project.

Requires Docker Compose, gcc, Playwright and a local Chromium-based browser.
Use TRINETRA_BROWSER_CHANNEL=chrome or msedge for system installations.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures"


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


def check_page(page, origin, kind, identifier, evidence):
    page.goto(origin + "/scans")
    page.locator("#scans-launch-btn").click()
    print("Launching", kind, flush=True)
    page.locator("form.dialog select").first.select_option(kind, timeout=65000)
    page.locator("#scan-target-input").fill(identifier)
    with page.expect_response(
        lambda res: res.url.endswith("/api/scans") and res.request.method == "POST"
    ) as result:
        page.locator("#scan-launch-submit").click()
    assert result.value.status == 202, result.value.text()[:350]
    scan_id = result.value.json()["id"]
    page.locator(f'a.scan-row[href="/scans/{scan_id}"]').click()
    page.locator(
        ".progress-header .status-succeeded, .progress-header .status-partial, .progress-header .status-failed"
    ).wait_for(timeout=120000)
    if page.locator(".progress-header .status-failed").count():
        raise AssertionError(page.locator(".scan-errors").inner_text())
    page.locator(".coverage-banner").first.wait_for()
    if kind == "local_path":
        coverage = page.locator(".scan-coverage")
        assert coverage.locator(".engine-detail .engine-ran").count() == 2, coverage.inner_text()
        assert "No gaps reported" in coverage.inner_text(), coverage.inner_text()
        assert "Semgrep files" in coverage.inner_text()
    page.get_by_text(evidence, exact=False).first.wait_for()
    page.goto(origin + "/explorer?q=" + ("rsa" if kind == "local_path" else evidence))
    page.get_by_text(evidence, exact=False).first.wait_for()
    print(f"Verified {kind} through browser and Explorer ({evidence})", flush=True)
    return scan_id


def run(inputs: Path):
    for corpus in ("positive", "deployment"):
        shutil.copytree(FIXTURES / corpus, inputs / corpus)
    # Regression for bare ampersands in JSX text. Also require an actual
    # finding, so excluding TSX altogether cannot make this test pass.
    for component in ("ComplianceDashboard", "MigrationPlanner", "RecommendationWorkspace", "ReportPreview"):
        shutil.copyfile(ROOT / "frontend/src/components" / f"{component}.tsx",
                        inputs / "positive" / f"{component}.tsx")
    (inputs / "positive/Hash.tsx").write_text(
        'import crypto from "node:crypto";\n'
        'export const Hash = () => <span>Test & Status {crypto.createHash("sha256").digest("hex")}</span>;\n'
    )
    binary = "imports.exe" if os.name == "nt" else "imports"
    subprocess.run(
        [
            "gcc",
            str(FIXTURES / "binary/imports.c"),
            "-o",
            str(inputs / binary),
            "-ladvapi32" if os.name == "nt" else "-lcrypto",
        ],
        check=True,
    )
    name = "trinetra-check-" + secrets.token_hex(6)
    port = free_port()
    origin = f"http://127.0.0.1:{port}"
    # Never use an operator's credentials, local inputs, or project data.
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("TRINETRA_", "AWS_", "BOOTSTRAP_", "COMPOSE_"))
    }
    env.update(
        TRINETRA_UI_PORT=port,
        TRINETRA_API_PORT=free_port(),
        TRINETRA_CORS_ORIGINS=origin,
        TRINETRA_JWT_SECRET=secrets.token_hex(48),
        TRINETRA_SCANNER_TOKEN=secrets.token_hex(48),
        BOOTSTRAP_ADMIN_PASSWORD=secrets.token_hex(24),
        TRINETRA_LOCAL_PROJECTS_DIR=str(inputs),
        TRINETRA_PKCS11_EXPORT="/inventory/hsm-export.json",
    )
    for kind in ("binary", "cloudhsm", "container"):
        env[f"TRINETRA_{kind.upper()}_SCANNER_URL"] = f"http://scanner-{kind}:8080"

    def compose(*args, **kwargs):
        return subprocess.run(
            [
                "docker",
                "compose",
                "--env-file",
                ".env.example",
                "-p",
                name,
                "-f",
                "docker-compose.yml",
                "-f",
                "docker-compose.scanners.yml",
                "--profile",
                "cloudhsm",
                "--profile",
                "binary",
                "--profile",
                "container",
                *args,
            ],
            cwd=ROOT,
            env=env,
            check=True,
            **kwargs,
        )

    try:
        compose("up", "--wait", "--wait-timeout", "150", "--build", "-d")
        with sync_playwright() as driver:
            browser = driver.chromium.launch(
                channel=os.getenv("TRINETRA_BROWSER_CHANNEL") or None, headless=True
            )
            page = browser.new_page()
            page.on("pageerror", lambda error: print("Page error", error.message[:300], flush=True))
            page.goto(origin + "/login")
            page.locator("#login-username").fill("admin")
            page.locator("#login-password").fill(env["BOOTSTRAP_ADMIN_PASSWORD"])
            page.locator("#login-submit").click()
            page.wait_for_url(lambda url: not url.endswith("/login"))
            for kind, identifier, evidence in [
                ("local_path", "positive", "2048 bits"),
                ("cloud_account", "hsm", "payments-signing"),
                (
                    "binary_file",
                    binary,
                    "CryptGenRandom" if os.name == "nt" else "EVP_sha256",
                ),
                ("container_image", "directory:deployment", "server.crt"),
            ]:
                scan_id = check_page(page, origin, kind, identifier, evidence)
                if kind == "local_path":
                    result = compose("exec", "-T", "scanner-source", "cat",
                                     f"/artifact-store/cbom/{scan_id}.json", capture_output=True)
                    assets = json.loads(result.stdout)["components"]
                    sites = {
                        (item["evidence"]["occurrences"][0]["location"], prop["value"])
                        for item in assets for prop in item["properties"]
                        if prop["name"] == "trinetra:detection-method"
                    }
                    assert ("java/CryptoUsage.java", "cbomkit_engine") in sites, sites
                    assert any(path == "Hash.tsx" for path, _ in sites), sites
            page.goto(origin + "/scans")
            entries = page.locator(".scan-entry")
            source = entries.filter(has_text="positive")
            source.locator(".scan-delete").click()
            dialog = page.get_by_role("dialog")
            dialog.get_by_role("button", name="Cancel").click()
            source.locator(".scan-delete").click()
            with page.expect_response(
                lambda res: res.request.method == "DELETE" and "/api/scans/" in res.url
            ) as removal:
                dialog.get_by_role("button", name="Delete scan").click()
            assert removal.value.status == 204, removal.value.text()[:350]
            source.wait_for(state="detached")
            assert entries.count() == 3
            print("Verified cancel and delete on disposable source scan", flush=True)
            compose("stop", "scanner-source")
            page.goto(origin + "/scans")
            page.locator("#scans-launch-btn").click()
            page.get_by_text("Worker could not verify", exact=False).first.wait_for(
                timeout=60000
            )
            assert (
                page.locator(
                    "option[value=local_path],option[value=git_repository]"
                ).count()
                == 0
            )
            print("Stopped source scanner removed from both launch options", flush=True)
            browser.close()
    finally:
        # Only resources in the newly generated, private test project.
        compose("down", "--volumes", "--rmi", "local", "--timeout", "4")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix=".test-tmp-compose-", dir=ROOT) as root:
        run(Path(root))
