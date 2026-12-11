# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [0.3.0] - 2026-12-11

Toolchain and platform release: stable Rust, current ESP-IDF, current tools and actions. No change to the BLE
or telemetry contracts (still 1.1.0) and no change to firmware behaviour. Findings F-31 to F-43 in
[docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md).

### Changed
- Rust: pinned nightly -> **stable 1.100.1**; edition 2021 -> 2024; `rust-version = "1.100"`; resolver 3 (`rust-toolchain.toml`, `Cargo.toml`).
- ESP-IDF: v5.5.5 -> **v6.0.3** (FreeRTOS and NimBLE as bundled), newlib selected explicitly (`.cargo/config.toml`, `sdkconfig.defaults`).
- `.cargo/config.toml`: no global `[unstable]` and no default target; firmware builds use the `cargo fw`, `fw-dev` and `fw-flash` aliases; linker set under the explicit target triple; ESP-IDF pin is overridable by environment.
- `.github/workflows/build.yml`: toolchain installed with `rustup`; `RUSTC_BOOTSTRAP` scoped to the firmware build step; runner pinned to `ubuntu-24.04`; `actions/cache@v6`; manual inputs `esp_idf_version` and `rust_toolchain`; ESP-IDF cache; generated-`sdkconfig` verification; richer `BUILD-INFO.txt`; host tests no longer need a target flag.
- `Cargo.toml`: version 0.3.0; dependency requirements unchanged (`esp-idf-svc` 0.53, `esp32-nimble` 0.13, `embedded-svc` 0.29).
- `Cargo.lock`: root package version only. The lock already held the newest set that resolves.
- `.github/dependabot.yml`: ignores the `esp-idf-*` 0.54/0.48/0.39 line, which `esp32-nimble` 0.13 cannot use.
- `scripts/validate_contracts.py`: checks toolchain, ESP-IDF and crate pins against docs and workflow; one `esp-idf-*` version in the lock; `RUSTC_BOOTSTRAP` confined to one place; no `ubuntu-latest`.
- Documentation: README, BUILD-AND-TEST (version baseline), ARCHITECTURE, SECURITY-AND-COMPLIANCE (R11 to R13), REQUIREMENTS-TRACEABILITY (REQ-BLD-003, REQ-BLD-004), OPERATIONS (HAT-9), REVIEW-FINDINGS, SECURITY.

### Not changed, by design
- `esp-idf-svc` 0.54.2, `esp-idf-sys` 0.39.0 and `esp-idf-hal` 0.48.0 (latest) are **not** used: `esp32-nimble` 0.13.0 requires `esp-idf-svc ^0.53.0` (see BUILD-AND-TEST).
- ESP-IDF v6.1.1 (latest stable) is not the default: the locked `esp-idf-sys` documents compatibility with 6.0 only. Selectable with `ESP_IDF_VERSION=v6.1.1`.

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
