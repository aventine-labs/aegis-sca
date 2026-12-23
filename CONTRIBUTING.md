# Contributing to aegis-sca

## Build & Verify Locally

```bash
make lint
make build
make test
```

## Contribution Rules

1. Preserve strictly zero external runtime dependencies (ISO C++20 STL + POSIX only).
2. Compile cleanly with `-Wall -Wextra -Werror`.
3. Every new lockfile parser or version range rule must include a deterministic regression case and a fail-closed mutant check in `test/aegis_sca_arch30_oracle.cpp`.
