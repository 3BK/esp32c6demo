# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning: [SemVer](https://semver.org/).

## [0.9.0] - 2026-12-14

### Corrected after the first CI runs (same version)

- **Image** (fifth build: firmware built and linked): `espflash save-image` (espflash 4.7, esp-idf-part 0.6) panicked
  reading `partitions.csv`; the two data partitions used the custom subtypes 0x40 / 0x41 and now use the standard
  subtype `undefined`. The firmware never checked the subtype.

- **Firmware link** (fourth build: compilation succeeded): the Mbed TLS C code needs the C function `memchr`, which a
  bare-metal target does not have (`undefined symbol: memchr` in `x509.c`). It is provided by
  `src/fw/libc_shim.rs`, the only `unsafe` code in the crate; the validator allows `unsafe` there alone and requires a
  `SAFETY:` comment on every block. Also: `set_io_capabilities` is chained into the BLE stack builder (as a separate
  statement its result was dropped, so pairing would not have required the passkey); `Stack::peripheral()` and
  `runner()` are methods; an unused method and two unused imports/mutables removed.

- **First firmware build** (58 errors against the real APIs of esp-radio 1.0.0-rc.0, trouble-host 0.7, esp-hal 1.3,
  embassy-sync 0.9, esp-storage 0.11, esp-bootloader-esp-idf 0.7 and mbedtls-rs 0.4):
  - `esp-storage` needs its `embedded-storage` feature for the `NorFlash` traits; the partition table is now parsed
    by a new host-tested library module, `src/partition_table.rs` (the bootloader crate's `partitions` module is
    configured out in 0.7). Tests: `tests/partition_table.rs`.
  - BLE (`trouble-host` 0.7): `HostResources` takes the controller type; `Host` is not in the prelude; `notify`
    takes a third argument; a write's value is read through its characteristic. The advertising and scan-response
    payloads are now built by the library (`gatt::encode_advertisement`, `encode_scan_response`; tests:
    `tests/advertising.rs`).
  - Wi-Fi (esp-radio 1.0.0-rc.0): `Interface` is a singleton without lifetime; `WifiController::new` returns the
    controller; no `start_async` / `stop_async`; **no WPA3-Personal configuration exists, so mode `wpa3` fails
    closed** (R49).
  - `embassy-sync` 0.9 `Mutex::lock` passes `&mut T`: the `Cell` accessors are closures now.
  - `Hmac::new` takes the SHA peripheral too; `mbedtls_rs::Tls::new` takes a random source (esp-hal's TRNG). The
    TLS session configuration is **not written** for mbedtls-rs 0.4: telemetry is off and refuses before any
    traffic (R50). Without a TLS context an idle task keeps the telemetry liveness report alive.

- **Dependencies** (from the first `Cargo.lock`): `embassy-executor` 0.9 -> **0.10** (it must be the version `esp-rtos`
  0.5 runs; the lock had both); `trouble-host` 0.8 -> **0.7** (it must use the `bt-hci` 0.9 that `esp-radio` 1.0.0-rc.0
  implements; the lock had `bt-hci` 0.9 and 0.10); `embassy-net` 0.8 -> **0.9** and `heapless` **0.9.4** (removes
  `heapless` 0.8.0 and its eight RustSec "unsound" advisories). Every other `"*"` is now the resolved version.
  `Cargo.lock` must be generated again.
- **Audit**: RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5 via `trouble-host` -> `p256` 0.13, BLE pairing) is accepted until
  2027-03-31 as risk R48; the audit job ignores only that advisory, behind a date check, and shows where each flagged
  crate comes from.
- **Validator**: the lock-file check reads `Cargo.lock` as TOML. It fails on the 0.8.0 lock, on a direct ESP-IDF
  dependency and on two versions of a crate the firmware needs once (`embassy-executor`, `bt-hci`, ...); a
  transitive ESP-IDF crate (from `mbedtls-rs-sys`) is a note. The workflow is manual-only (`workflow_dispatch`) and the
  validator fails on any automatic trigger.
- **Tests**: `req_sta_001_mixed_credentials_are_reported_as_such` built a device with key-store level `none`, so the
  default build refused its Identity write; it now uses `common::enterprise_ready()`. `tests/pbes2_kat.rs` typed an
  array of byte strings of different lengths (E0308). Three unused imports removed.

**The runtime is replaced: `esp-hal`, `esp-rtos` and the Embassy executor, with no FreeRTOS and no ESP-IDF.** The ESP-IDF
firmware of 0.8.0 (FreeRTOS, NimBLE, NVS, the ESP-TEE vault) is gone. Every rule stayed in the host-tested library;
the firmware files are new wiring. **Breaking:** a different firmware, a different partition table (`partitions.csv`)
and a different store, so **a committed 0.8.x configuration is not carried over**: provision every device again, after
`espflash erase-flash`. The enterprise modes now need the **eFuse HMAC key**, burned once per board in a manufacturing
step (irreversible). BLE contract 5.0.0 -> 5.1.0 (the wire format is unchanged; new `scheduling` and `storage` blocks
and rewording) and telemetry contract 1.3.0 -> 1.4.0 (a clock requirement). The package is renamed
`esp32c6-embassy-demo`. Findings F-110 to F-127 in [docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md).

**Nothing in `src/fw/` has been compiled or run, there is no `Cargo.lock`, and the TLS date check is not enabled
(R44)**; see "Not verified" below.

#### Added
- **The Embassy firmware** (`src/main.rs`, `src/fw/`): tasks for control, BLE (`trouble-host`), Wi-Fi and the network
  (`esp-radio`, `embassy-net`), telemetry (SNTP and HTTPS over `mbedtls-rs`), the button and indicator, and a
  supervisor; flash access over `embedded-storage`; the hardware vault. Each file states which API names were seen in
  the `esp-hal` examples and which were not.
- **A resumable commit** (REQ-EMB-001 to -003): the key decryption runs in slices of `PBKDF2_SLICE_ITERATIONS` with a
  yield between them; `Provisioning::begin_commit`, `commit_prepared`, `PreparedCommit` (a generation counter refuses a
  commit whose staging moved); `gatt::plan_write`, `WritePlan`, `commit_outcome`; `pbes2::Pbkdf2Block` and
  `vault::KeyDecryption`.
- **Task liveness** (`src/watchdog.rs`, REQ-EMB-004): every task reports; the supervisor feeds the 8 s hardware
  watchdog only while all have reported within 5 s.
- **A wall clock** (`src/clock.rs`, REQ-EMB-005): SNTP packet logic, a clock over the monotonic timer, no TLS before it
  is set.
- **The configuration store** (`src/kvstore.rs`, REQ-STORE-001 to -004): two flash slots, CRC-32, the valid marker
  written last, read-back, power-loss safe; replaces NVS.
- **The eFuse-rooted vault** (`src/hmac_vault.rs`, `src/fw/vault_hw.rs`, REQ-VAULT-007): the KEK is
  `HMAC-SHA-256(eFuse key, "E6KV-KEK-v1" || handle)`, the handle is 256 random bits in a flash sector of its own,
  written only once the KEK has encrypted; AES-256-GCM through the RustCrypto `aes-gcm` crate.
- `telemetry::split_https_url` (REQ-TEL-003); `partitions.csv`; `certs/collector-ca.pem` (a **placeholder** that refuses
  every TLS session); `scripts/vault_reference.py`.
- 74 new unit tests (342 in total, was 268): `tests/commit_stages.rs`, `config_store.rs`, `gatt_plan.rs`,
  `hmac_vault_flow.rs`, `liveness_and_clock.rs`, `pbkdf2_stepper.rs`, `telemetry_url.rs`, and a RAM NOR flash with
  power-loss injection at every operation (`tests/common/flash.rs`).
- Requirements REQ-EMB-001 to -006, REQ-STORE-001 to -004, REQ-TEL-003, REQ-VAULT-007; risks R41 to R47; CNSA gap
  G12; hardware tests HAT-35 to HAT-39 and a new HAT-19 (MTU and chunking), HAT-25 to HAT-34 rewritten; STPA: hazard
  H-10, constraint SC-10, controller C6, 18 more unsafe control actions (92) and loss scenarios LS-23 to LS-30 (30).
- CI: builds on push to `main` and on pull requests (0.8.0 had only a manual trigger, F-110), a lock-file job, a
  forbidden-dependency check (no ESP-IDF, FreeRTOS or NimBLE crate in the firmware graph).

#### Changed
- Key-store levels: `none` < `hw-sealed` < `hardware-resident` (`tee-sealed` of 0.8.0 renamed); the default build
  requires `hw-sealed`; the level is measured by a vault probe at boot and fails closed.
- The advertisement carries the UUID and the scan response the name; a new passkey is generated for every pairing
  attempt; there are no bonds.
- The telemetry POST has a 30 s overall timeout and reads the status line only (a redirect is a failure).
- The target is `riscv32imac-unknown-none-elf` (Tier 2): no `build-std`, no `RUSTC_BOOTSTRAP`, no nightly, no C toolchain.
- The personality reset destroys the KEK by erasing its handle, then the store, and asks the Wi-Fi task to leave the
  access point before the chip restarts.
- All documents rewritten for the new runtime; the stale-documentation check of the validator covers the whole set.

#### Removed
- ESP-IDF, FreeRTOS, the `esp-idf-*` crates, `esp32-nimble`, the raw NimBLE adapter and the `ble-idf` feature,
  the `tee` feature, `components/kek_vault`, `sdkconfig.defaults` and `sdkconfig.defaults.tee`, `build.rs` and `embuild`,
  the 0.8.0 `Cargo.lock`, NVS, BLE bond storage, the `RUSTC_BOOTSTRAP` exception.

#### Fixed
- F-110 to F-116 (documentation that did not match the code, the workflow trigger that had regressed, the traceability
  matrix, stale statements, a false positive in the validator).

#### Not verified
Nothing was compiled or run, and no hardware was used. **`src/fw/` has never been type-checked** and the dependency set has
never been resolved (R46); the `esp-hal` HMAC calls (R39), the `esp-radio` enterprise configuration (R45) and the
`trouble-host` calls were written from examples or from memory; the TLS wall-clock hook is not installed (R44); the slice
time, the flash stalls and the heap sizes are unmeasured (R38, R42, HAT-35). What did run: the validator script
(`validate_contracts.py`), the Python references for PBES2 and the vault, and a syntax parse of every `.rs` file.

## [0.8.0] - 2026-12-11

The enterprise private key is sealed under a **TEE-held key-encryption key**, and the errors found when the 0.7.0
package was checked are fixed. **Breaking:** BLE contract 4.1.0 -> 5.0.0 (a new `enterprise_kek` characteristic that
enterprise clients must use first, ATT errors 157 to 159, the NVS keys of the key and its passphrase replaced by one
sealed record). Devices committed in an enterprise mode by 0.6.x or 0.7.x have no sealed record and are faulted: they need
a personality reset. Personal-mode devices are unaffected. Findings F-100 to F-109 in
[docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md); the design is in [docs/KEY-PROTECTION.md](docs/KEY-PROTECTION.md).

#### Added
- **The vault** (`src/vault.rs`): `kek-init` makes the TEE draw a 256-bit AES key from its hardware RNG and keep it; at the
  commit the device decrypts the uploaded PKCS#8 key with its passphrase, converts it to DER, has the TEE encrypt the DER with
  **AES-256-GCM** under the KEK and a fresh 96-bit IV, once, and stores only the record (`E6KV | version | suite | IV |
  length | ciphertext | tag`); at every boot the TEE opens it. The KEK has no getter, encrypts exactly once, lives for one BLE
  connection and is destroyed by a failed commit, by a stale-KEK check and by the personality reset. There is no software
  fallback and no RSA.
- **Software PBES2** (`src/pbes2.rs`): SHA-384/512, HMAC, PBKDF2 and the AES-256 inverse cipher in safe Rust, no new
  dependency; `tests/pbes2_kat.rs` checks it against OpenSSL, `hashlib` and `cryptography` known answers.
- The commit **detects a wrong passphrase** (ATT 154), refuses a key that is not EC P-384 (152), refuses more than 20000 PBKDF2
  iterations (153) and refuses a key whose embedded public point is not the leaf certificate's (159). OpenSSL 3 writes no
  public point, so for those keys only `scripts/check_enterprise_credentials.py` matches key and certificate (R27).
- The TEE backend, **unverified**: `src/tee.rs`, `components/kek_vault` (a C shim), `sdkconfig.defaults.tee`, Cargo feature `tee`.
- `SecretBytes`, `scrub_slice`, `SecretBuf::from_bytes`; `Provisioning::init_kek`, `discard_kek`, `verify_vault`,
  `commit_with_vault`; `gatt::handle_write_with_vault`; `ConfigField::Kek` (`kek` in the status); `der::parse_encrypted_pkcs8`,
  `parse_pkcs8_ec_key`, `CertSummary::public_point`.
- Requirements REQ-VAULT-001 to REQ-VAULT-006, REQ-KEY-001 to -003 revised; hardware tests HAT-30 to HAT-34 (the TEE
  spike) and HAT-25 to HAT-29 revised; risks R37 to R40, threats T25 to T28; STPA: more unsafe control actions and loss scenarios.
- **Static checks in `scripts/validate_contracts.py`** that stand in for a compiler where there is none: every `match` on a
  project enum covers every variant or has a catch-all; every `use` of a library or test-helper item names a `pub` item;
  documents may not describe a state the code no longer has (stale contract version, removed features, renamed functions).
- 54 new unit tests (268 in total, was 214): `tests/vault_flow.rs` (28), `tests/pbes2_kat.rs` (11), and new cases in the
  enterprise provisioning, key-store, profile, credential, secret and contract tests.

#### Changed
- The committed configuration holds **no** secret for an enterprise mode: `EnterpriseCredentials` is the identity, the chain
  and the sealed record. The key passphrase is used once and never stored; `release_secrets` now concerns only the personal
  passphrase.
- Key-store levels: `none`, `tee-sealed`, `hardware-resident` (was `encrypted-at-rest` in the middle). The default build
  requires `tee-sealed`; `insecure-lab` requires `none` but the vault must still work. The level is measured by a vault
  probe at boot (was Kconfig symbols).
- `kek-init` is refused (ATT 156) on a device below the required level; the status lists `kek` among the missing fields
  of an enterprise mode until it has run.
- The supplicant receives the key as plain PKCS#8 DER with a null password (HAT-32).
- `firmware::factory_reset` destroys the KEK first, then erases NVS; the main loop opens the sealed key for every Wi-Fi
  session start and scrubs the opened copy.
- `Provisioning::prepare_commit` returns `Result<(), ConfigError>`: it validates without touching the vault.
- Cargo.toml/Cargo.lock root version 0.8.0; the validator, workflow, PR template and all documents follow.

#### Removed
- The Cargo feature `allow-software-key`, the level `encrypted-at-rest`, `sdkconfig.defaults.secure` (NVS encryption and
  Secure Boot overlay), the NVS keys `ent_key` and `ent_kpass` (a commit deletes them if they exist), the key and passphrase
  fields of `EnterpriseCredentials`, the key-store Kconfig cfg-flag measurement.

#### Fixed (errors found in the 0.7.0 package)
- `tests/provisioning_lifecycle.rs` had a `match field` over eight `ConfigField` variants with four arms and no catch-all:
  compile error E0004, present since 0.6.0, so that test file could not build (F-100).
- README and OPERATIONS stated BLE contract 4.0.0 while the contract had been 4.1.0 since 0.7.0 (F-102).
- Stale statements: ARCHITECTURE named `BleContext::connected` / `disconnected` and `firmware::start_wifi`, which 0.7.0
  replaced; SECURITY-AND-COMPLIANCE said GPIO4 drives the indicator (GPIO10 since 0.5.0) (F-103).

#### Not verified
Nothing was compiled or run, and no hardware was used. Beyond the earlier list: **the whole TEE backend** (the shim's calls into
`esp_tee_sec_storage_*` were written without the header; IV handling, key deletion and the RNG source are unconfirmed; nothing
shows that `esp-idf-sys` builds ESP-TEE), that the supplicant accepts a DER key with a null password, the time of the software
PBKDF2 on the C6 and its effect on the BLE connection, and that the pure-Rust PBES2 compiles (its algorithm was checked with a
Python twin against OpenSSL) (R37 to R40, HAT-30 to HAT-34).

## [0.7.0] - 2026-12-11

RAII throughout, and a key-store policy for the enterprise private key. **Behaviour change:** in the default build the
enterprise modes are **refused** on the ESP32-C6 (ATT error 156 at the first enterprise write), because the requested
hardware-resident key store does not exist for a P-384 key on this chip and the Wi-Fi supplicant could not use it anyway
([docs/KEY-PROTECTION.md](docs/KEY-PROTECTION.md)). BLE contract 4.0.0 -> 4.1.0 (additive). Devices committed in an
enterprise mode by 0.6.x are faulted until the key-store level is decided and the device gets a personality reset.
Findings F-89 to F-99 in [docs/REVIEW-FINDINGS.md](docs/REVIEW-FINDINGS.md).

### Added
- `src/keystore.rs`: protection levels (`none`, `encrypted-at-rest`, `hardware-resident`), the level each build requires, the gate; `platform::EspKeyStore` measures the device (never reports `hardware-resident`; fails closed).
- Cargo feature `allow-software-key` (requires only `encrypted-at-rest`); `insecure-lab` now also requires nothing. Default requires `hardware-resident`.
- `src/secret.rs`: `SecretString`, `SecretBuf`, `ScrubOnDrop`, `scrub_bytes`. `src/txn.rs`: `Transaction` and `KeyValueStore`. `pem::normalize_pem_secret`.
- RAII owners: `ConnectionScope`, `WifiSession`, `SupplicantCredentials`, `OutputPin`, `InputPin`; `Provisioning::release_secrets`, `with_key_protection`.
- `docs/KEY-PROTECTION.md` (verdict, evidence, options, hardening, personality reset, eFuse budget), an RAII section in `docs/ARCHITECTURE.md`, `sdkconfig.defaults.secure` (opt-in overlay, no default eFuse block).
- BLE contract: `keyStore` block, ATT error 156, `provisioning.personality`.
- Requirements REQ-KEY-001 to -003, REQ-RAII-001 to -006, REQ-BLD-009; hardware tests HAT-25 to HAT-29; risks R32 to R36; threats T21 to T24; STPA: 8 more unsafe control actions and 4 more loss scenarios.
- 51 new unit tests (214 in total, was 163): `tests/secret_raii.rs` (16), `tests/txn_rollback.rs` (10), `tests/keystore_policy.rs` (18), release tests (5), plus updates. CI runs the host tests under the default build, `allow-software-key` and `insecure-lab`.

### Changed
- Secrets are `SecretString`s (never reallocate, scrubbed whole buffer, redacted `Debug`, constant-time equality); `DeviceConfig.password` and `EnterpriseCredentials.key_pem` / `key_passphrase` changed type.
- A commit is a `Transaction`: whatever it wrote is removed on any failure, including a panic (previously only the marker was removed).
- The supplicant credentials are owned by `SupplicantCredentials` inside `WifiSession` (stop, clear, scrub, release); the leaked buffers and the two global once-flags are gone.
- The main loop no longer clones the configuration every 500 ms; the shared state releases its copy of the secrets once the Wi-Fi session has its own.
- A BLE connection is a `ConnectionScope`; a host reset or a replaced connection now discards staged values.
- "Personality reset" is the name for the physical factory reset (wording in the log, contract and documents).
- `der::KeyProtection` renamed `der::Pkcs8Protection`. R28 corrected (the supplicant's time check may be on by default). `docs/ENTERPRISE-WIFI.md` opens with the availability warning.
- `Cargo.toml`/`Cargo.lock` root version 0.7.0; the validator checks the key-store contract, RAII hygiene, the feature wiring and the new documents.

### Removed
- The hand-written `scrub` function and the `Drop` impls that called it; `platform::enterprise_configure`, `enterprise_enable` and their globals; `BleContext::connected` / `disconnected`.

### Not verified
Nothing was compiled or run on hardware. Beyond the earlier list: the key-store Kconfig symbol names, that `nvs_flash_init` initialises encrypted NVS under `CONFIG_NVS_ENCRYPTION`, the behaviour of the supplicant's `clear` calls, and `EspNvs::set_raw` / `remove` signatures (R31, R34).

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
