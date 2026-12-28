# aegis-sca

[![CI](https://github.com/aventine-labs/aegis-sca/actions/workflows/ci.yml/badge.svg)](https://github.com/aventine-labs/aegis-sca/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/aventine-labs/aegis-sca/badge)](https://scorecard.dev/viewer/?uri=github.com/aventine-labs/aegis-sca)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Zero-dependency, zero-telemetry, sub-100 microsecond local-first SCA scanner for OSV, OpenSSF `MAL-*` malware, CISA KEV, and FIRST EPSS.**

No cloud API calls per PR. No lockfile uploads to third-party SaaS servers. No Python, Node, Java, or OpenSSL runtime dependencies. `aegis-sca` compiles upstream OSV, OpenSSF `MAL-*`, CISA KEV, and FIRST EPSS feeds into a SHA-256 verified binary `mmap` index (`.asdb`), then scans `requirements.txt`, `package.json`, `Cargo.lock`, `go.mod`, and `composer.lock` locally in **< 100 microseconds**.

```bash
# Build from source (zero external dependencies: C++20 STL + POSIX mmap only)
make build

# 1. Compile local offline mmap index from OSV + CISA KEV + FIRST EPSS
./bin/aegis-sca build-index \
  --osv osv_bundle.json \
  --kev known_exploited_vulnerabilities.json \
  --epss epss_scores.csv \
  --out osv_live.asdb

# 2. Scan workspace manifests (or single source file with 3-state reachability)
./bin/aegis-sca scan --index osv_live.asdb --workspace . --format sarif --out aegis-sca.sarif --fail-on kev

# 3. Sub-100us pre-install / AI-agent package gate (exits 2 on OpenSSF MAL-* or CISA KEV)
./bin/aegis-sca gate --index osv_live.asdb --ecosystem PyPI --package num2words --version 0.5.15 --json

# 4. Inspect compiled .asdb header metadata, record counts, and SHA-256 integrity
./bin/aegis-sca info --index osv_live.asdb --json
```

---

## Measured Real-World Performance (27,439 Upstream OSV Advisories + CISA KEV + 433k EPSS)

Measured live against real upstream PyPI OSV (`27,439` advisories), CISA `known_exploited_vulnerabilities.json` (`1,867` CVEs), and FIRST EPSS (`433,425` scores) on Linux x86_64:

| Benchmark Metric | Measured Value |
| :--- | :--- |
| **External Runtime Dependencies** | **`0`** (ISO C++20 STL + POSIX `mmap`; not even OpenSSL or libcurl) |
| **Telemetry / Outbound Network During Scan** | **`0 bytes`** (100% offline, air-gap safe) |
| **Index Compilation Time (`27,439` OSV + `1,867` KEV + `433,425` EPSS)** | **`465 ms`** (`O(N)` bucketed alias dedup -> `21,362` canonical records, `12,283` `MAL-*`) |
| **Compiled SHA-256 Verified `.asdb` Size** | **`2.6 MiB`** (128-byte aligned header + fail-closed SHA-256 digest check) |
| **Per-Workspace Manifest Scan Latency** | **`< 100 us`** (`~83 us` typical on `django@3.2.1`) |
| **Live OpenSSF `MAL-*` Catch (`num2words@0.5.15`)** | Blocked fail-closed (`MAL-2025-6794`, exit code `2`) |
| **Live CISA KEV Catch (`marimo@0.22.0` vs `0.23.0`)** | `0.22.0` blocked (`CVE-2026-39987`), `0.23.0` allowed |

---

## Core Design Principles

1. **Non-Suppressible Malware & CISA KEV Policy (Z3-Proven `.aeg` Kernel):** The policy verdict function (`src/aegis/aegis_sca_policy_kernel.aeg`) is formally verified under Z3 `QF_BV` (`100% UNSAT`, `0` axioms): any OpenSSF `MAL-*` advisory or CISA KEV actively exploited CVE ALWAYS returns hard block (`-9965`), even if unimported or transitive.
2. **Honest 3-State Reachability (Zero Silent False Negatives):** When scanning a source file (`--file app.py`), `aegis-sca` distinguishes `REACHABLE_CONFIRMED`, `IMPORTED_SYMBOL_UNKNOWN` (never silently suppresses when OSV lacks symbol metadata), `UNDECIDED_DYNAMIC` (detects `importlib.import_module`, `__import__`, `import()`, `call_user_func`), and `TRANSITIVE_UNREACHED`.
3. **Fail-Closed Binary Index Integrity:** Every `.asdb` binary index embeds a 128-byte header with a FIPS 180-4 SHA-256 digest over the entire payload. A single flipped byte causes `loadAndVerify` to fail closed with exit code `1`.
4. **Exact Ecosystem Version Semantics:** Native PEP 440 + PEP 503 normalization (`PyPI`) and SemVer 2.0 (`npm`, `crates.io`, `Go`, `Packagist`).
5. **SARIF 2.1.0 & GitHub Action Ready:** Drop `aegis-sca` directly into GitHub Code Scanning with `action.yml`.

---

## GitHub Action Usage

```yaml
- name: Run local-first aegis-sca scan
  uses: aventine-labs/aegis-sca@v0.1.0
  with:
    index: ./sca_osv_kev_epss.asdb
    workspace: .
    format: sarif
    output-file: aegis-sca.sarif
    fail-on: kev
```

---

## Verification & Fail-Closed Mutants (`make test`)

Running `make test` compiles and executes `test/aegis_sca_arch30_oracle.cpp` under `AddressSanitizer` + `UndefinedBehaviorSanitizer`, killing **8/8 fail-closed mutants (`M-SCA-1..8`)**:

- `M-SCA-1`: Unimported OpenSSF `MAL-*` must still hard-block (`-9965`).
- `M-SCA-2`: 1-byte tampered `.asdb` mmap index must fail closed on SHA-256 verification.
- `M-SCA-3`: PEP 503 normalization & PEP 440 / SemVer 2.0 `< fixed` vs `>= fixed` boundary exactness.
- `M-SCA-4`: Imported package with missing OSV symbol metadata never silently suppressed.
- `M-SCA-5`: Dynamic imports escalate cleanly to `UNDECIDED_DYNAMIC`.
- `M-SCA-6`: Native CISA `known_exploited_vulnerabilities.json` parser catches KEV CVEs.
- `M-SCA-7`: Multi-ecosystem scan across `requirements.txt`, `package.json`, `Cargo.lock`, and `go.mod` + valid SARIF 2.1.0 output.
- `M-SCA-8`: End-to-end CLI exit code contract (`0` clean, `2` policy violation, `1` bad/tampered index).

---

## License, Security & Patent Boundary

- **License:** Apache License, Version 2.0 ([LICENSE](LICENSE)).
- **Patent Boundary:** Audited `NONE` overlap across all 24 filed Aventine Labs LLC USPTO PPAs; see [PATENT_BOUNDARY_AUDIT.md](PATENT_BOUNDARY_AUDIT.md).
- **Security Policy:** See [SECURITY.md](SECURITY.md).
