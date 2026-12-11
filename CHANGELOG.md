# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [0.6.0] - 2026-12-11

Enterprise Wi-Fi and the host-build fix. **Breaking:** BLE contract 3.0.0 -> 4.0.0 (four new characteristics, two new
mode values, ATT errors 143 to 155, the status can list `identity`, `chain`, `key`, `keypass`). Devices committed with
0.5.x stay locked and keep working. Findings F-76 to F-88 in [docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md); the
feature is described in [docs/ENTERPRISE-WIFI.md](docs/ENTERPRISE-WIFI.md).

### Fixed
- `cargo test` / `cargo clippy` on the host failed with `error[E0433]: cannot find 'espidf' in 'embuild'` in `build.rs`
  (CI run 48813903479): `embuild` is now a build-dependency with its `espidf` feature (F-76).
- The NVS mode buffer was too small for `wpa3-enterprise` (F-78); `persist_config` now reads into heap buffers (F-79) and removes the keys that do not belong to the mode (F-80).

### Added
- **WPA2-Enterprise and WPA3-Enterprise (192-bit) with EAP-TLS**, requested at first use over BLE: mode values `wpa2-enterprise` and `wpa3-enterprise`; characteristics `wifi_identity`, `enterprise_chain`, `enterprise_key`, `enterprise_key_passphrase`.
- Strict P-384 policy: PEM chain (leaf first, 2 to 6 certificates, EC P-384, ECDSA-SHA-384, each issued by the next) and one PKCS#8 `ENCRYPTED PRIVATE KEY` (PBES2, PBKDF2-HMAC-SHA-384 or -512, AES-256-CBC); every refusal has its own ATT error (143 to 155) and status reason.
- Chunked upload (append, empty write clears, whole-value validation at the commit); write-once like every other setting.
- `src/pem.rs`, `src/der.rs`, `src/enterprise.rs`; `EnterpriseCredentials`, `StoredValues`, `Provisioning::from_stored_values`, `stored_values_match`; `platform::enterprise_configure` / `enterprise_enable` (unsafe, `SAFETY:` comments).
- `scripts/check_enterprise_credentials.py`: run **before** the upload; applies the device's rules and also checks the passphrase and that the key belongs to the leaf certificate (the device cannot).
- `docs/ENTERPRISE-WIFI.md`; requirements REQ-PROV-013, REQ-PROV-014, REQ-ENT-001 to REQ-ENT-004, REQ-BLD-007, REQ-BLD-008; hardware tests HAT-20 to HAT-24; risks R27 to R31; threats T16 to T20; STPA: 16 more unsafe control actions and 4 more loss scenarios.
- 56 new unit tests (163 in total, was 107): `tests/enterprise_credentials.rs` (22), `tests/enterprise_provisioning.rs` (23), and new cases in the profile, status, validation and contract tests; `tests/common/pki.rs` holds an OpenSSL-generated throw-away P-384 hierarchy and negative cases.
- Validator: `embuild` feature, stray root Rust files, private-key armour in sources, the pre-flight script's limits and OIDs against the Rust, enterprise contract block.

### Changed
- BLE contract 4.0.0; `Characteristic::ALL` has ten entries; `Cargo.toml` and `Cargo.lock` root version 0.6.0.
- `CONFIG_ESP_TASK_WDT_TIMEOUT_S=20` and the Wi-Fi enterprise Kconfig symbols in `sdkconfig.defaults` (CI reports them; unverified).
- `status::select_security` handles the enterprise modes; `WifiSecurity` gained `Wpa2Enterprise` and `Wpa3Enterprise192`.

### Removed
- Five stale Rust test copies at the repository root of the 0.5.0 archive (F-77).

### Not verified
Nothing was compiled or run on hardware. The enterprise path in particular: supplicant call sequence and length conventions, Kconfig names, `PmfConfiguration`, device mbedTLS support for the key protection, WPA3-Enterprise behaviour (R31).

## [0.5.0] - 2026-12-11

STPA-driven hardening and a replaceable BLE layer. **Breaking:** BLE contract 2.0.0 -> 3.0.0 (status values, ATT
error codes, staged values discarded on reconnect, no bonding), telemetry contract 1.2.0 -> 1.3.0, indicator moved
from GPIO4 to GPIO10. Devices committed with 0.4.x stay locked. Findings F-57 to F-75 in
[docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md); analysis in [docs/STPA-ANALYSIS.md](docs/STPA-ANALYSIS.md).

### Added
- `docs/STPA-ANALYSIS.md`: STAMP/STPA analysis (7 losses, 9 hazards, 9 constraints, control structure, 40 unsafe control actions, 11 loss scenarios, traceability).
- `docs/BLE-LAYER.md`: the BLE-layer decision, evidence, adapter differences, unverified identifiers and a gated cut-over.
- `src/gatt.rs`: transport-neutral GATT profile (`Characteristic`, `LinkSecurity`, `AttError`, `handle_write`, `parse_uuid128_le`).
- `src/guard.rs`: `PairingGuard` (lock-out) and `Backoff` (reconnect).
- `src/ble_common.rs`, `src/ble_wrapper.rs`, `src/ble_idf.rs`, `src/storage.rs`, `src/platform.rs` (replacing the BLE, NVS and `unsafe` code that was inside `firmware.rs`).
- Cargo feature `ble-idf` (experimental raw NimBLE adapter); CI builds it but never uploads it.
- Requirements REQ-PROV-010 to -012, REQ-SEC-010 to -014, REQ-GATT-001 to -003, REQ-HMI-001, -002, REQ-REL-001, REQ-BLD-005, -006, REQ-STPA-001; hardware tests HAT-13 to HAT-19; risks R18 to R26.
- 47 new unit tests (107 in total, was 60): `tests/gatt_profile.rs` (14), `tests/resilience.rs` (12), and new cases in the lifecycle (+10), status (+4), reset (+2) and contract (+5) tests.

### Changed
- Staged values are discarded whenever a BLE connection starts or ends (REQ-PROV-010).
- The status shows commit readiness: `unprovisioned:ready`, `unprovisioned:missing:<fields>`, `unprovisioned:invalid:<reason>`.
- Rejected writes return ATT errors that say why (codes 3, 5, 13, 15, 128 to 142).
- Persisting is verified by read-back before the lock; the marker is removed on a mismatch.
- Pairing is not bonded and nothing is persisted by the BLE stack (`CONFIG_BT_NIMBLE_NVS_PERSIST=n`, one connection at a time).
- Pairing lock-out: 5 failed sessions, then 60 s without advertising, doubling to 15 min, passkey rotated.
- Factory reset: sampled by a dedicated 100 ms task, serialised with a commit, wipes RAM and stops Wi-Fi.
- Wi-Fi reconnect uses exponential back-off (5 s to 5 min).
- Advertising and status are decided every 500 ms (was 5 s).
- GPIO through the ESP-IDF C API; indicator on GPIO10 blinks by state.
- `Cargo.toml`/`Cargo.lock` root version 0.5.0; `build.yml` firmware job is a matrix; artifact named with the commit; `scripts/validate_contracts.py` checks the new contract fields, STPA traceability and the `unsafe` boundary.
- Documentation updated throughout; the `nimble-rs` description in BUILD-AND-TEST was corrected.

### Removed
- `firmware.rs` code for BLE, NVS and `unsafe` (moved), `Provisioning`-independent status formatting (`format_device_status`).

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
