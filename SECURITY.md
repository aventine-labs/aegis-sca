# Security Policy

## Reporting a Vulnerability

Please report security issues privately rather than opening a public GitHub issue:

- **GitHub Security Advisories:** Use the private "Report a vulnerability" button on the repository Security tab.
- **Email:** `security@aventinelabs.com`

Include the manifest file or OSV feed input, exact version range edge case, or sanitizer stack trace. We acknowledge reports within 48 hours.

## Security Design Guarantees

- Zero external runtime dependencies (`ISO C++20` STL + POSIX `mmap` only).
- Zero outbound network requests or telemetry during `scan`, `gate`, or `info`.
- Fail-closed SHA-256 verification on every `.asdb` binary index load (`M-SCA-2`).
- CI executes the full 8-mutant oracle suite under `ASan + UBSan`.
