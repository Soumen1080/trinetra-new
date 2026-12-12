# Trinetra — Post-Quantum Cryptography (PQC) Migration & Risk Platform

Trinetra is an automated **Cryptographic Bill of Materials (CBOM)** discovery and **Post-Quantum Cryptography (PQC) Risk Assessment** platform. It analyzes source code and infrastructure to find legacy cryptography (e.g., RSA, ECC, 3DES), evaluates quantum threats (Shor's and Grover's algorithms), models Mosca's inequality ($X + Y > Z$), and provides NIST-aligned migration roadmaps.

---

## Run locally with Docker Compose

1. Copy [.env.example](.env.example) to an untracked `.env`. If you already have a configuration, compare it with the example before upgrading. Back up the database and reports before running migrations.
2. Generate three independent values, one for each of `TRINETRA_JWT_SECRET`, `TRINETRA_SCANNER_TOKEN` and `BOOTSTRAP_ADMIN_PASSWORD`. Run the following command once per value and keep the results private.

```sh
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

3. Start the production-mode configuration. The API entrypoint applies Alembic migrations. The default services are the frontend, backend, Redis, Celery worker and source scanner. For development, add the development override to mount the backend code read-only.

```sh
docker compose config --quiet
docker compose up --build -d --wait
# Development with local backend code
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --build -d --wait
```

4. Open [the UI](http://localhost:3000) and sign in as `admin` with your bootstrap password. Once the account exists, remove `BOOTSTRAP_ADMIN_PASSWORD` and recreate the backend. An existing account keeps its password. Never reuse values from earlier sample configurations. Replace any previously deployed sample keys and reset any account that used a shared password. Removing a file from Git leaves earlier commits intact.
5. On **Scans**, choose **Launch scan → Local path** and enter `positive`. The supplied fixture lives under the default input root. Open the scan and look for RSA at `python/crypto_usage.py`, line 16, with a measured 2048-bit key. Try `negative` for the zero-finding control. Read the coverage panel on both scans.

The UI and API bind to loopback on ports 3000 and 8000 by default. Set `TRINETRA_UI_PORT`, `TRINETRA_API_PORT` and the corresponding `TRINETRA_CORS_ORIGINS` for other ports. Keep the private scanner and Redis ports unpublished. Put access controls and TLS at the deployment boundary before allowing remote users. This single-host example uses SQLite and shared Docker volumes. Operators should restrict egress, protect the volumes as sensitive data and plan retention for staged files and evidence.

## Configure the input and scanners

Set `TRINETRA_LOCAL_PROJECTS_DIR` to a dedicated directory containing only approved inputs. Compose mounts it read-only at `/scan-inputs`. Submit a **relative path**. The worker resolves and stages it under a per-scan directory on a different volume. Supply a self-contained tree without links. For Git, supply an HTTPS URL without embedded credentials and optionally a branch, tag or SHA. The scan records the resolved commit. For private repositories, stage an authorized checkout locally.

Optional scanners require both the corresponding profile and worker URL in your deployment environment. Enable only the services you intend to use. For example, set `TRINETRA_CLOUDHSM_SCANNER_URL=http://scanner-cloudhsm:8080` and `TRINETRA_PKCS11_EXPORT=/inventory/hsm-export.json` to exercise the sample export with the following command.

```sh
docker compose -f docker-compose.yml -f docker-compose.scanners.yml --profile cloudhsm up -d --build --wait
```

| Profile | Worker setting | Input and coverage |
| --- | --- | --- |
| `container` | `TRINETRA_CONTAINER_SCANNER_URL=http://scanner-container:8080` | Prefer `registry/repo@sha256:…`. Syft reports known installed packages. Submit `directory:deployment` separately for local certificates, configuration and SBOMs. |
| `binary` | `TRINETRA_BINARY_SCANNER_URL=http://scanner-binary:8080` | Relative path to a benign ELF or PE file. The packaged engine recognizes selected dynamic imports. Static and indirect calls remain unobserved. |
| `cloudhsm` | `TRINETRA_CLOUDHSM_SCANNER_URL=http://scanner-cloudhsm:8080` | `hsm` reads the export under `/inventory`, mounted from `TRINETRA_HSM_INVENTORY_DIR`. Other scopes are `aws:REGION`, `azure` and `gcp:LOCATION` when their provider configuration is available. |
| `network` | `TRINETRA_NETWORK_SCANNER_URL=http://scanner-network:8080` | Set `TRINETRA_NETWORK_TARGETS` to a comma-separated list of exact authorized `tls://host:port` or `ssh://host:port` endpoints. Only approved endpoints are selectable. |

For AWS, supply `AWS_REGION` and least-privilege temporary credentials via the environment. Azure needs `TRINETRA_AZURE_VAULT_URL` and `TRINETRA_AZURE_TOKEN`. Google Cloud needs `TRINETRA_GCP_PROJECT` and `TRINETRA_GCP_TOKEN`. Keep real credentials outside source control. Provider readiness checks configuration. Verify inventory permissions against an authorized test account before relying on results. No live HSM access is required to read an export.

Readiness is sampled from the worker about every 10 seconds. Redis expires reports after 40 seconds. If no mode is ready, check the reasons in **Launch scan**, refresh availability and inspect the relevant service logs. Recreate the worker and affected services after configuration changes.

## Assess and migrate

- **Explorer** shows evidence, missing key sizes and scan coverage. A library indicates a dependency. Establish how the application uses it before deciding on a replacement. Zero findings can reflect missing inputs or engines.
- In a finding, review the observed evidence and edit owner context. Confirm how long data must stay confidential, its sensitivity, exposure and estimated migration time. The risk view separates key-establishment candidates from unresolved context and signature-only concerns.
- Compare timing using **X + Y > Z**. X is the confidentiality lifetime, Y is migration time and Z is an assumed threat horizon. Each is measured in years. The what-if comparison leaves the stored assessment unchanged.
- **Migration** groups actionable recommendations by prerequisite wave. Record an owner, target system, replacement, effort and basis, compatibility results and rollback. Completion requires a passing check with evidence and a later completed scan of the same target and application. A person must review that scan's coverage and verify remediation. An export of HSM objects cannot establish signing compatibility.
- See [the product plan](update.md), [scanner limitations](scanners/README.md) and [the measured benchmark](docs/accuracy_benchmark.md) for release evidence and remaining work.

## Development checks

From the repository root, use Python 3.12 or later in a virtual environment, Go 1.27 and Node.js with npm.

```sh
python -m pip install -e "./backend[dev,report]"
python -m pytest backend/tests
go -C scanners test ./cbom-go/... ./source/... ./binary/... ./container/... ./cloudhsm/... ./egress/...
npm --prefix frontend ci
npm --prefix frontend test
npm --prefix frontend run build
```

The [benchmark guide](docs/accuracy_benchmark.md) includes opt-in native, browser and compatibility checks.
