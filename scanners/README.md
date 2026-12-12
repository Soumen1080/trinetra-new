# Trinetra scanners

Go services that discover cryptographic assets and publish one immutable
CycloneDX 1.6 CBOM per scan. They detect; they never decide. Every judgement
lives behind the API (P1).

```
scanners/
  go.work                 Go workspace tying the modules together
  cbom-go/                shared module — one CBOM builder, one HTTP boundary
    cbom/                 Finding -> CycloneDX; sort, dedup, determinism, validation
    scannerapi/           auth, body cap, UUID validation, graceful shutdown
    targetpath/           path resolution — rejects anything escaping the input root
    artifactstore/        atomic, immutable writes
  source/                 the source-code scanner service
    internal/engine/      the pluggable detection-engine boundary
    cmd/                  the service binary
    cmd/gencbom/          regenerates the golden CBOM the Python tests read
  container/              the deployment-artefact scanner service
    internal/engine/      syft, x509/pki, config and theia engines
    cmd/                  the service binary
    cmd/gencbom/          regenerates the golden container CBOM
  cloudhsm/               the cloud and HSM scanner service
    internal/engine/      aws kms (sigv4) and pkcs#11 engines
    cmd/                  the service binary
    cmd/gencbom/          regenerates the golden cloud/HSM CBOM
  egress/                 the live TLS/SSH observation service (Phase 11A)
    internal/engine/      verified TLS and SSH host-key observation engines
    cmd/                  the service binary
  binary/                 the binary analysis service (Phase 11B)
    internal/engine/      ELF/PE imports, optional Ghidra, OSV-Scanner and Presidio engines
    cmd/                  the service binary
    scripts/              Ghidra CryptoDetector script
```

Five services, not one, because their blast radii differ: the container scanner
needs registry egress to pull images, the cloud scanner holds cloud credentials,
the egress scanner needs outbound network access for live probing, the binary
scanner is slow and resource-intensive, and the source scanner needs none of these.
A compromised image pull cannot reach the source tree, cloud credentials, or the
live network.

## Detection engines

Trinetra does not write its own detector. It runs maintained upstream engines
behind thin adapters, and §7.1 governs each one: **every upstream tool is a
source of evidence, never a source of verdicts.**

**Source scanner:**

| Engine | Covers | Status |
|---|---|---|
| `SemgrepEngine` | Python, Java, Go, JS/TS including React TSX, C/C++ and taint analysis | Bundled in Docker |
| `CBOMkitEngine` | Java, Python and experimental C# | Bundled in Docker |

**Container scanner:**

| Engine | Covers | Status |
|---|---|---|
| `SyftEngine` | crypto libraries, OS packages, language dependencies | Working |
| `PKIEngine` | X.509 certificates, public and private key material | Working |
| `ConfigEngine` | declared TLS versions, cipher suites, SSH algorithms | Working |
| `TheiaEngine` | image-layer certs, gitleaks secrets, Java security config | Set `TRINETRA_THEIA_BINARY` |
| `SBOMEngine` | components asserted by third-party CycloneDX 1.4–1.6 and SPDX 2.x | Working |

**Cloud/HSM scanner:**

| Engine | Covers | Status |
|---|---|---|
| `KMSEngine` | AWS KMS keys, specs, ownership | Working (verified against a live KMS API) |
| `AzureEngine` | Key Vault keys, Managed HSM | Working (`TRINETRA_AZURE_VAULT_URL` + `_TOKEN`) |
| `GCPEngine` | Cloud KMS keys, protection level | Working (`TRINETRA_GCP_PROJECT` + `_TOKEN`) |
| `PKCS11Engine` | HSM tokens, key objects, firmware, FIPS, PQC capability | Working (reads an inventory export) |

**Egress scanner (Phase 11A):**

| Engine | Covers | Status |
|---|---|---|
| `TLSEngine` | One verified handshake, TLS version, cipher suite and negotiated group when available | Built in. Use system trust or mount a private CA bundle and set `TRINETRA_TLS_CA_FILE` inside this service. |
| `SSHEngine` | Presented host key type only | Stops before authentication. Host identity, KEX, MACs and PQC compatibility remain unverified. |

**Binary scanner (Phase 11B):**

| Engine | Covers | Status |
|---|---|---|
| `ImportEngine` | Selected ELF/PE dynamic imports | Built in. Cannot resolve static or indirect use. |
| `GhidraEngine` | Crypto constants (AES S-box, SHA IVs, MD5/DES tables) and API calls in stripped binaries | Set `TRINETRA_GHIDRA_BINARY` + script path |
| `OSVEngine` | CVE detection in dependencies | Set `TRINETRA_OSV_BINARY` |
| `PresidioEngine` | NER-based PII detection (SSN, credit cards, names, etc.) | Set `TRINETRA_PRESIDIO_URL` |

Azure and GCP take an **operator-supplied bearer token** rather than managing
credentials themselves. Both providers' token flows are interactive or
identity-bound and do not belong inside a scanner; passing a short-lived token
in also means Trinetra never holds a long-lived cloud secret.

Two decisions worth knowing. **PKCS#11 reads an operator-produced inventory
export rather than dlopen-ing a vendor `.so`**: loading a vendor native library
into a service that holds cloud credentials is unnecessary attack surface, HSMs
usually sit on networks the scanner cannot reach, and an export is reviewable by
a human first. **SigV4 is implemented in one file rather than pulling the AWS
SDK**: three read-only calls do not justify that dependency tree in a service
that must be vendorable for an air-gapped install.

Each scanner runs the applicable engines for the requested input and
merges their findings, because a CBOMkit hit and a Semgrep taint path about the
same call site are complementary evidence rather than duplicates. Where both
resolve the same site, the record that actually observed a key size wins the
merge — absent means unobserved, never zero (P3).

An engine whose binary is missing is **skipped and reported as a coverage gap**,
never silently ignored: a missing engine means a smaller inventory, and the user
has to be able to see that.

### Source engine coverage

The source image includes [Semgrep 1.189.0](https://github.com/semgrep/semgrep)
with the JSX ampersand fix and the digest-pinned
[CBOMkit Action v2.4.0](https://github.com/cbomkit/cbomkit-action/tree/v2.4.0).
Docker copies only the action and dependency JARs from the release image.
Java 21 reads the staged checkout locally with a 1 GiB heap limit per scan.
Each invocation writes a consolidated CBOM in its own temporary directory.
Trinetra does not build the scanned project. Java symbol resolution can be
incomplete without compiled classes. Go and TSX rely on Semgrep.

For a native installation, set `TRINETRA_CBOMKIT_JAR` to the action JAR and
`TRINETRA_CBOMKIT_VERSION` to its release. Keep the adjacent `java/scan`
directory. An optional `TRINETRA_CBOMKIT_BINARY` takes precedence for a
custom wrapper accepting the checkout path and emitting CycloneDX JSON on stdout.

After rebuilding with `docker compose up -d --build --wait`, open a previous
source scan and select **Rescan**. The new run uses the selected Git reference,
which may have advanced. Check the revision and engine versions under
**Scanner coverage**. The file count comes from Semgrep. CBOMkit reports
occurrences, which may overlap those files. A successful run does not establish
complete coverage. The historical scan retains its original warnings.

## Running

```sh
# Tests (no external services required)
go test ./cbom-go/... ./source/... ./container/... ./cloudhsm/... ./binary/... ./egress/...

# Rule-pack lint — enforces the two load-bearing rule constraints
python ../scripts/lint_rules.py ../rules

# Accuracy against the labelled corpus
python ../scripts/benchmark_accuracy.py

# Regenerate the golden CBOM (review the diff; never regenerate blindly)
go run ./source/cmd/gencbom \
  -input-root /tmp/in -ref target -rules ../rules -out /tmp/out
```

The service requires `TRINETRA_SCANNER_TOKEN` (≥32 characters, compared by
SHA-256 digest in constant time). Its port is never published to the host.

## The two rules every Semgrep rule obeys

Both are load-bearing, both are brittle by nature, and
`scripts/lint_rules.py` enforces them mechanically in CI rather than at review
time.

1. **Match call expressions, never bare identifiers.** A rule matching the token
   `rsa` flags `rsa = "some string"`. `tests/fixtures/negative` asserts that no
   rule does.
2. **Interpolate captured values into the message.** Semgrep OSS emits no
   `metavars` field, so the message string is the *only* channel that can carry a
   key size back to the adapter. A rule that forgets silently loses the size and
   the finding degrades to `NEEDS_CONTEXT`.

## Invariants worth knowing before changing anything here

- **Byte-identical output for identical input.** `bom-ref` values are
  content-derived and the timestamp is supplied by the caller, never read from
  the clock inside the builder. Golden-CBOM diffs are meaningless without this.
- **A library finding never carries an algorithm.** OpenSSL being installed
  proves a crypto implementation exists, not that any algorithm is used.
  Enforced in `Finding.Normalise`, in `Validate`, in Pydantic, and as a database
  CHECK constraint.
- **Validation happens twice** — in Go before the write, in Python on ingest.
  Schema drift on either side is caught at the boundary, not three layers deep.
- **Zero components is a valid result.** A repository genuinely free of
  cryptography is a real answer, not an error.
- **Artifacts are immutable.** A retried scan finds the existing document and
  resumes at ingest rather than overwriting it.
- **Evidence never carries a host path**, and client-facing errors never carry
  one either. Paths are forward-slashed everywhere, so a finding reads the same
  whether it was produced in a Linux container or on a Windows laptop.
- **Trinetra stores no secret material.** A private key yields a finding with a
  fingerprint, its parameters and `Redacted=true` — the key bytes are never read
  into a finding in the first place.
- **Declared crypto is not observed crypto.** Everything the config and
  container engines find is `is_observed=false`; only a live handshake
  (Phase 11A) observes, and a load balancer routinely accepts what a config
  forbids.
- **A library finding never implies an algorithm**, and `pqc_since: null` in the
  knowledge base means *not recorded*, never *unsupported*.
- **Metadata only from a KMS or an HSM.** Both exist so key material never
  leaves them; a scanner that extracted a key would defeat the control it is
  inventorying. Credentials are redacted in logs and never written anywhere.
- **Second-hand evidence is labelled as such.** A component an external SBOM
  asserted is `medium` confidence at best and says so in its evidence note —
  Trinetra did not observe it, and a finding's confidence must reflect who
  actually looked.
- **A missing cloud credential is a named gap, never silence.** "No keys found"
  is the most dangerous possible output for a cloud scanner, so every
  unavailable engine reports what it could not inventory and why.
