# Changelog

## [0.1.0] - 2026-12-23

### Added
- Initial standalone Apache-2.0 release of `aegis-sca`: zero-dependency C++20 local-first OSV + OpenSSF `MAL-*` + CISA KEV + FIRST EPSS binary mmap SCA engine.
- `build-index`, `scan` (`text`, `json`, `sarif`), `gate`, and `info` CLI subcommands.
- Native lockfile parsers for `requirements.txt` (PyPI), `package.json` (npm), `Cargo.lock` (crates.io), `go.mod` (Go), and `composer.lock` (Packagist).
- Z3-verified `.aeg` reachability & non-suppressible `MAL-*`/CISA KEV policy kernel (`src/aegis/aegis_sca_policy_kernel.aeg`).
- 8-mutant `ASan+UBSan` verification oracle (`M-SCA-1..8`), GitHub Action (`action.yml`), and SHA-pinned CI/Release/Scorecard workflows.
