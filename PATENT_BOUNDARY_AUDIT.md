# Patent & Commercial IP Boundary Audit: aegis-sca

**Audit Date:** 2026-12-23
**Work Order:** `AL-DEV-1026`
**Auditor Standard:** Aventine Labs LLC Canonical Entity Fact Registry (24 Filed USPTO PPAs)

## 1. Clean-Room Construction Guarantee

- `aegis-sca` is a standalone, zero-dependency, Apache-2.0 C++20 local Software Composition Analysis (SCA) CLI and mmap advisory index engine.
- It performs **read-only static manifest parsing and local OSV/MAL/KEV/EPSS lookup** only.
- It contains zero eBPF probes, zero PQC lattice enclaves, zero TEE/HSM/TPM rollback mechanisms, zero document signing, and zero proprietary runtime control-plane daemons.

## 2. Filed USPTO PPA Non-Overlap Verification

| Patent Cluster | USPTO Serials | Overlap with `aegis-sca`? | Reason |
| :--- | :--- | :--- | :--- |
| `#1` OOB Optical ECDH QR Key Exchange | `64/099,999` | **NONE** | No QR or ECDH key exchange. |
| `#2` BLE RSSI Proximity Lock + Heap Scrubbing | `64/100,018` | **NONE** | No BLE, hardware lock, or vault scrubbing. |
| `#3` SovereignScan eBPF Syscall IPC Tracing | `64/103,643` | **NONE** | Zero eBPF or kernel syscall tracing; static file/manifest lookup only. |
| `#4` LatticeProxy PQC Seed Ratcheting | `64/103,649` | **NONE** | Zero PQC or network proxy. |
| `#5-#8`, `#13` TEE Attestation, Rollback, Decoy Vault, TPM/HSM | `64/113,496..500`, `64/122,086` | **NONE** | Zero TEE, TPM, HSM, enclave, or rollback guard. |
| `#9` Dynamic Vector Canvas Keypad | `64/122,058` | **NONE** | CLI/CI tool only; no auth UI keypad. |
| `#10` QuantumWrap PQC Local DB | `64/122,067` | **NONE** | Public unencrypted OSV advisory cache only; no PQC database encryption. |
| `#11` Patient Root Node & eBPF Health | `64/122,073` | **NONE** | No health data or eBPF. |
| `#12` Multi-Stream Defensive AI (Epistemic Ue) | `64/122,081` | **NONE** | Deterministic version range and exact lookup rules only. |
| `#14-#23` ARX Micro-Grid, SCIF, Photonics, Cooling, Maritime CBOM | `64/133,357..403` | **NONE** | Physical hardware and maritime infrastructure unrelated to SCA. |
| `#24` QR Cross-Device FCRA Document Signing | `64/133,410` | **NONE** | No document signing or FCRA workflow. |

## 3. Commercial Open-Core Boundary

- **Public OSS Scope (`aventine-labs/aegis-sca`, Apache-2.0):** Local `.asdb` OSV/MAL/KEV/EPSS index compiler, sub-100us offline scanner, SARIF 2.1.0 output, and CI/pre-install gate CLI.
- **Closed Commercial Scope (`AegisInvestigo` / `AegisSIAM` Enterprise):** Whole-repo interprocedural call-graph verification, automated counterexample proof synthesis, runtime agent identity enforcement, and fleet-wide compliance dashboards.
