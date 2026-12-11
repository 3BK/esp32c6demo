# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [0.2.0] - 2026-12-11

Hardening, build and test-structure release. **Breaking:** provisioning clients must now pair, an
`https://` URL and a valid passphrase are required, and build-time Wi-Fi/URL defaults are gone. Contract
versions 1.0.0 -> 1.1.0. Detailed findings: [docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md).

### Added
- `src/lib.rs`, `config.rs`, `contract.rs`, `status.rs`, `telemetry.rs`: host-testable library (validation, status, payload, policy).
- `src/firmware.rs`: ESP-IDF wiring moved out of `main.rs`.
- `tests/` (4 test files and a fixtures module): 38 unit tests named `req_*`.
- `scripts/validate_contracts.py`: contract, constant, lockfile, hygiene and traceability checks.
- `docs/`: architecture, build and test, security and compliance, requirements traceability, operations, review findings.
- `rust-toolchain.toml`, `sonar-project.properties`, `.editorconfig`, `SECURITY.md`, `.github/dependabot.yml`, `.github/pull_request_template.md`.
- Cargo feature `insecure-lab` (open Wi-Fi and HTTP, lab only).

### Changed
- `.cargo/config.toml`: `ldproxy` linker, `build-std`, pinned `ESP_IDF_VERSION`, `espidf_time64`.
- `Cargo.toml`: version 0.2.0; ESP-IDF crates are target-specific dependencies; lint settings; `insecure-lab` feature.
- `Cargo.lock`: root package version only (0.1.0 -> 0.2.0); no dependency changes.
- `build.rs`: calls `embuild` only for the ESP-IDF target.
- `sdkconfig.defaults`: main-task stack, panic-reboot, NimBLE Secure Connections only and bond persistence, certificate bundle, certificate time checks.
- `contracts/*.json`: version 1.1.0, security block, limits, ENC/AUTHEN properties, `https` transport, `connected` status value, `$schema` fixed.
- `.github/workflows/build.yml`: rewritten (triggers, least privilege, host tests, audit, pinned tools, artifacts with checksums).
- `.gitignore`: secrets and editor files.
- `README.md`: rewritten.

### Fixed
- Markdown-link text in the default telemetry URL, test data and `$schema`.
- Boot failure after an over-long BLE write; main loop terminating on Wi-Fi configuration errors; panics on a poisoned mutex.
- HTTP responses not checked; no HTTP timeout; unbounded tick queue; undersized thread stacks.

### Security
- Authenticated, encrypted BLE provisioning; HTTPS with certificate validation; SNTP before TLS.
- Passphrase policy; no open networks by default; no credentials in firmware or artifacts; redacted logging.

### Removed
- Build-time `WIFI_SSID`, `WIFI_PASS` and `TELEMETRY_URL` defaults.
- `GIT_DEFAULT_HASH`, `pull-requests: write`, `espup`, debug environment dumps from the workflow.
- `#[cfg(test)]` module from production source.

## [0.1.0]

Initial demo (BLE provisioning, Wi-Fi station, HTTP telemetry).
