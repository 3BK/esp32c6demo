# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [0.4.0] - 2026-12-11

Write-once provisioning, WPA3/WPA2 selection and CNSA alignment. **Breaking:** BLE contract 1.1.0 -> 2.0.0.
Provisioning clients must write the new mode (optional) and commit characteristics; after the commit every write is
rejected until a physical factory reset; the telemetry URL is no longer readable. Devices flashed with 0.3.x have no
commit marker and must be provisioned again. Findings F-44 to F-56 in
[docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md).

### Added
- `src/config.rs`: `Provisioning` state machine (unprovisioned, locked, faulted), `stage`, `prepare_commit`, `commit`; `WifiMode` (`wpa3` default, `wpa2`); `DeviceConfig` with redacted `Debug`.
- `src/reset.rs`: `HoldTimer` for the factory-reset gesture (BOOT, 10 s, stalled-loop clamp).
- BLE characteristics `wifi_mode` and `provisioning_commit`; status values `unprovisioned` and `fault`.
- Factory reset: BOOT (GPIO9) held 10 s while running; erases NVS (configuration and BLE bonds); waits for release before restart.
- `docs/CNSA-ALIGNMENT.md`: CNSA 1.0/2.0 alignment, algorithm inventory, gap register G1 to G11.
- Telemetry contract 1.2.0: `collectorTlsPolicy` (TLS 1.3/1.2, AES-256-GCM/SHA-384 suites, secp384r1, certificate sizes, excluded families).
- `SHA384SUMS` next to `SHA256SUMS` in the release artifact.
- Hardware acceptance tests HAT-10 (WPA3/WPA2), HAT-11 (write-once), HAT-12 (factory reset).
- Requirements REQ-PROV-007 to -009, REQ-SEC-008, -009, REQ-CRY-001 to -003; 60 unit tests (was 38).
- `tests/provisioning_lifecycle.rs`, `tests/factory_reset.rs` (replacing `tests/config_updates.rs`).

### Changed
- `src/status.rs`: `select_security(mode, passphrase)`; `WifiSecurity::{Open, Wpa2Personal, Wpa3Personal}`; `format_device_status`.
- `src/firmware.rs`: staging and commit callbacks; WPA3/WPA2 thresholds; BLE advertising only while unprovisioned; Wi-Fi driver no longer given the NVS partition; all configuration characteristics write-only.
- `src/contract.rs`, `contracts/ble-provisioning-contract.json`: version 2.0.0, `provisioning` block, new NVS keys `wifi_mode` and `prov_done`, new UUIDs, `factoryResetHoldMs`.
- A raw 64-digit hexadecimal key is accepted only in `wpa2` mode.
- `sdkconfig.defaults`: WPA3 SAE, TLS 1.2/1.3 only, client only, no ChaCha20-Poly1305, DTLS or renegotiation (where the symbols exist).
- `.github/workflows/build.yml`: three-tier `sdkconfig` check (required, forbidden, advisory), SHA-384 checksums.
- `scripts/validate_contracts.py`: write-only characteristic rule, collector TLS policy, `unsafe` and `SAFETY:` rule, SHA-384 and CNSA documentation checks, requirement-ID check.
- Documentation rewritten for the new behaviour; `Cargo.toml`/`Cargo.lock` root version 0.4.0.

### Removed
- Mutable runtime configuration (`RuntimeConfig`, `apply_update`, revision counter, deferred persistence).
- BLE read access to the telemetry URL.
- BLE advertising after the device is provisioned.

## [0.3.0] - 2026-12-11

Toolchain and platform release: stable Rust 1.100.1, edition 2024, ESP-IDF v6.0.3 with newlib, `cargo fw` aliases,
`RUSTC_BOOTSTRAP` scoped to the firmware step, `ubuntu-24.04`, `actions/cache@v6`, manual version inputs,
ESP-IDF cache, generated-`sdkconfig` verification. Contracts unchanged (1.1.0). The latest `esp-idf-svc` 0.54.2 and
ESP-IDF v6.1.1 were not adopted (see docs/BUILD-AND-TEST.md). Findings F-31 to F-43.

## [0.2.0] - 2026-12-11

Hardening, build and test-structure release. **Breaking:** provisioning clients must pair, an `https://` URL and a
valid passphrase are required, and build-time Wi-Fi/URL defaults are gone. Contract 1.0.0 -> 1.1.0. Library crate,
`tests/` separation, validator script, documentation set, rewritten workflow, authenticated BLE, HTTPS with
certificate validation, SNTP, passphrase policy, redacted logging. Findings F-01 to F-30.

## [0.1.0]

Initial demo (BLE provisioning, Wi-Fi station, HTTP telemetry).
