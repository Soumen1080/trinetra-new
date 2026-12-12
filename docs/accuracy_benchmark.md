# Trinetra discovery benchmark

These measurements describe the checked-in corpus on 12 December 2026. They do not estimate accuracy on arbitrary repositories or prove that a deployment is safe.

## Source rules

Run `python scripts/benchmark_accuracy.py --json --held-out` with Semgrep 1.189.0 on PATH and installed in the same Python environment. The JSON includes hashes for the rules, corpus and held-out files. Semgrep errors, unexpected sites, missed labels, incorrect key lengths and unresolved modes fail the check. Review any ground-truth change alongside the affected files.

This measures the Semgrep rules alone. The separate Docker check in `scripts/verify_compose.py` requires CBOMkit evidence for Java and a TSX finding alongside the four React components that previously produced partial parsing warnings. The Docker check does not measure combined precision or recall.

| Language | True positive sites | False positive sites | Missed sites | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| Python | 13 | 0 | 0 | 100% | 100% |
| Go | 4 | 0 | 0 | 100% | 100% |
| Java | 5 | 0 | 0 | 100% | 100% |
| JavaScript | 4 | 0 | 0 | 100% | 100% |
| C | 3 | 0 | 0 | 100% | 100% |
| TypeScript | 1 | 0 | 0 | 100% | 100% |
| C++ | 1 | 0 | 0 | 100% | 100% |
| **Labelled total** | **31** | **0** | **0** | **100%** | **100%** |

A site is a relative path and line. Both expected algorithms must match on the Go and Python lines containing MD5 and SHA-1. This produces **33 algorithm findings at 31 sites**. All six labelled key sizes and nine labelled cipher modes matched. Other sizes and modes may be unobserved. Parameter-only matches do not count as independent algorithms. Precision is TP divided by TP plus FP. Recall is TP divided by TP plus FN. A group without a denominator has an undefined score.

The [positive fixtures](../tests/fixtures/positive) include PyCryptodome, Python cryptography, JCA, Node crypto and OpenSSL calls inside wrappers. The [negative controls](../tests/fixtures/negative) include comments, strings and misleading identifiers for all seven languages. Calls inside wrappers exercise their implementations. This benchmark does not validate interprocedural tracing of callers.

The separate held-out check measured **3/3 SHA-2 sites** and no additional SHA-2 sites in copies of `backend/app/services/cache.py`, `backend/app/schemas/common.py` and `backend/app/schemas/artefact.py`. This small sample comes from Trinetra itself. It needs independent third-party projects, additional frameworks and larger negative sets before any wider claims.

## Scanner to inventory checks

The [native integration suite](../backend/tests/api/test_scanner_pipeline.py) starts real scanner binaries with temporary input and artifact directories. It submits API requests, runs the worker function directly, reads the CycloneDX document and checks the persisted scan-specific inventory. It also stops each service and verifies that new work and rescans are refused. Redis and Celery are exercised separately by the browser suite.

| Scanner | Controlled input | Verified output and limits |
| --- | --- | --- |
| Source | Local directory and the same tree at a pinned commit over loopback HTTPS | Both yielded the same 33 labelled findings. Git recorded the resolved revision. The negative tree yielded zero. CBOMkit was unavailable and the scans were partial. |
| Container | Local OCI registry with a digest-pinned image | One known package, libssl3. No algorithm was inferred. Filesystem-only engines were skipped. |
| Container | Unpacked deployment | Nine findings on the measured host, including certificate and nginx evidence. Theia was absent. |
| Cloud/HSM | Read-only PKCS#11 export | Two modules and four private or secret key records, including the 2048-bit payments signing key. The duplicate public counterpart is excluded. Live cloud authorization and signing were untested. |
| Binary | Compiled benign Windows PE fixture | One CryptGenRandom import. The fixture is never executed. Linux CI checks the EVP_sha256 ELF import. Static and indirect calls remain unobserved. |
| Network | Loopback TLS and SSH peers | TLS recorded a verified protocol and X25519MLKEM768 negotiation. SSH recorded the presented Ed25519 host key and reported unobserved key exchange. |

These non-source checks assert specific evidence. They have no exhaustive negative corpus, so precision and recall remain **unmeasured**. A missing tool can change coverage and counts. A partial scan with zero findings is inconclusive.

Install the backend development dependencies, Go 1.27, Git, gcc, Semgrep and Syft. Linux builds of the binary fixture also need OpenSSL development headers. From PowerShell run the following commands.

```powershell
$env:TRINETRA_NATIVE_TESTS = "1"
python -m pytest backend/tests/api/test_scanner_pipeline.py -s
```

On Linux use `TRINETRA_NATIVE_TESTS=1 python -m pytest backend/tests/api/test_scanner_pipeline.py -s`. For the browser test, install Playwright with Chromium or set `TRINETRA_BROWSER_CHANNEL=chrome` for installed Chrome. Run `python scripts/verify_compose.py`. It creates a randomly named Compose project with temporary credentials and fixture-only inputs. Cleanup removes only that project's test resources.

## Compatibility lab

Run `go -C scanners test -v -count=1 ./egress/internal/engine -run TestCompatibilityLab`. The lab issues an ephemeral certificate, verifies the intended trust chain and checks rejection under an unrelated trust store. Both peers use Go 1.27.0, TLS 1.3 and Ed25519 authentication. Each successful case uses 30 fresh handshakes on Windows loopback. The client counts TLS bytes read and written during the handshake. Rates use the sum of handshake durations and exclude TCP setup.

| Offered groups and server configuration | Negotiated result | Mean bytes | Median | p95 | Handshakes/s |
| --- | --- | ---: | ---: | ---: | ---: |
| X25519 on both peers | X25519 | 883 | 0.521 ms | 1.046 ms | 1,977 |
| X25519MLKEM768 on both peers | X25519MLKEM768 | 3,155 | 1.000 ms | 1.617 ms | 1,413 |
| Both offered, classical-only server | X25519 fallback | 2,105 | 1.001 ms | 1.452 ms | 1,410 |
| Hybrid-only client, classical-only server | Rejected | — | — | — | — |

The timing sample is machine-specific. Hybrid key establishment does not verify PQC certificate signatures, SSH key exchange, a hardware signer or application throughput. Record peer versions, workload, observed result, measurements and follow-up scan in the corresponding migration item. Leave untested combinations marked untested.
