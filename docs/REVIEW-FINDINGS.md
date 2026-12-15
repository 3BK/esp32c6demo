# Review findings and their resolution

Reviewed: the original `esp32c6demo-main` package (11 files), read from the uploaded archive, then each revision
against the requests that followed. Severity: **High** = breaks the build or is remotely exploitable;
**Medium** = weakens security or robustness; **Low** = quality, governance or documentation; **Info** = no change
needed. Evidence is by inspection. Items marked *(unverified)* could not be confirmed by running the build.
Items marked **self-found** are errors or unverified choices in an earlier revision of this package.

## Review of 0.1.0 (resulting in 0.2.0)

### Build and CI

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-01 | High | `.cargo/config.toml` | Linker set to `riscv32-esp-elf-gcc` with `-C default-linker-libraries`. esp-idf-sys/embuild expect `ldproxy`, and that GCC is not on `PATH` outside an exported espup environment. The workflow's diagnostic steps suggest linker discovery was an open problem *(unverified)*. | `ldproxy` linker, `build-std`, `espidf_time64`, `MCU` and pinned `ESP_IDF_VERSION`, as in the esp-rs template. |
| F-02 | High | `build.yml` | `workflow_dispatch` only: no build on push or pull request. | Triggers on push to `main`, pull requests and manual dispatch; concurrency control. |
| F-03 | Medium | `build.yml` | `GIT_DEFAULT_HASH: sha256` set for the whole job: forces SHA-256 `git init`, wrong for an existing SHA-1 repository and unnecessary for a SHA-256 one. | Removed; object format is recorded instead. |
| F-04 | Medium | `build.yml` | `permissions` included `pull-requests: write`, which nothing uses. | `contents: read` only. |
| F-05 | Medium | `build.yml` | `espup` installed for a RISC-V ESP-IDF build that does not need it; `espup` and `espflash` unpinned; `cargo build` without `--locked`. | `ldproxy` and `espflash` pinned and cached; `--locked` build. |
| F-06 | Medium | `build.yml` | Debug steps dump `export-esp.sh` and filtered environment variables into public logs. | Removed; a short tool-version step replaces them. |
| F-07 | Low | `build.yml` | `upload-artifact@v4`, no `if-no-files-found`, no job timeouts, no checksums or build record. | `@v7`, `error` on empty upload, timeouts, checksums, `BUILD-INFO.txt`, `Cargo.lock` copy. |
| F-08 | Medium | `.cargo/config.toml`, `README.md` | `-Z build-std` existed only on the CI command line, so the README's `cargo build` instructions could not work locally. | `build-std` aliases; README rewritten. |
| F-09 | Medium | (none) | No dependency audit, no Dependabot, no component inventory in artifacts. | `cargo-audit` job, `dependabot.yml`, `Cargo.lock` shipped with artifacts. |

### Source and contracts

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-10 | High | `src/main.rs` | Default telemetry URL and a test value are the literal text `[http://...](http://...)` (markdown link syntax pasted from rendered text), not valid URLs. The default could never post. | Defaults removed; validator rejects the pattern; regression test. |
| F-11 | Medium | `http-telemetry-contract.json` | `$schema` is `[https://...](https://...)`: not a valid URI, breaks schema tooling. | Plain URL; checked in CI. |
| F-12 | High | `src/main.rs` | A BLE write longer than the NVS read buffer (URL over 255 bytes, SSID over 63, passphrase over 127) is persisted; on the next boot `get_str(..)?` fails and `main` returns: persistent boot failure until NVS is erased (CWE-20, CWE-400). | Validation on write; tolerant load; REQ-PROV-004/006. |
| F-13 | High | `src/main.rs` | Errors from `apply_wifi_config_if_needed` and `ensure_wifi_connected` use `?` in the main loop. An SSID or passphrase that does not fit the Wi-Fi types ends the main task: remotely triggered denial of service. | Errors are logged and the loop continues; invalid values are rejected earlier. |
| F-14 | Medium | `src/main.rs` | `expect("config mutex poisoned")` panics. | Poison-tolerant lock. |
| F-15 | Medium | `src/main.rs` | Unbounded `mpsc` channel; worker stack of 4096 bytes with logging; main-task stack left at the default. | Bounded queue (8); 8 KiB worker stack; `CONFIG_ESP_MAIN_TASK_STACK_SIZE=8192`. |
| F-16 | Medium | `src/main.rs` | HTTP status logged but never checked; no request timeout. | 10 s timeout; only 2xx is success. |
| F-17 | Low | `src/main.rs` | Telemetry JSON built with `format!` and no escaping (safe today only because the device id is a constant). | Identifier sanitised; tested. |
| F-18 | Low | `src/main.rs` | Leftover comment `// or Arc::new(ch) ...`; redundant `TryInto` import; three near-identical write handlers (duplication). | One `bind_config_write` helper; imports cleaned. |
| F-19 | Low | `ble-provisioning-contract.json` | `format_wifi_status` can emit plain `connected`, which the contract did not list. | Added to `allowedValues`; tested. |

### Security

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-20 | High | `src/main.rs` | BLE provisioning had no pairing, encryption or authentication: anyone in range could write Wi-Fi settings and read the URL (CWE-306, CWE-319). | Secure Connections with MITM and bonding, per-boot random passkey on the console, `*_ENC`/`*_AUTHEN` on all characteristics, legacy pairing off. |
| F-21 | High | `src/main.rs` | Telemetry over plain HTTP by default; HTTPS impossible because `use_global_ca_store: false` and no certificate bundle (CWE-319, CWE-295). | HTTPS-only, certificate bundle, `https` required by validation and contract. |
| F-22 | Medium | `src/main.rs` | An empty passphrase selected an open network; no length rules (CWE-521). | Passphrase policy; open networks only with `insecure-lab`. |
| F-23 | Medium | `src/main.rs` | `WIFI_SSID`/`WIFI_PASS` read with `option_env!` and compiled into the image and CI artifact (CWE-798, CWE-540). | Removed; hygiene check forbids build-time configuration. |
| F-24 | Medium | `src/main.rs` | Logged the full telemetry URL (may carry tokens) and derived `Debug` on a struct holding the passphrase (CWE-532). | Redacting `Debug`, URL redaction; URL credentials rejected (CWE-522). |
| F-25 | Medium | `src/main.rs`, `sdkconfig.defaults` | No time source, so certificate validity could not be enforced. | SNTP, `CONFIG_MBEDTLS_HAVE_TIME_DATE`, HTTPS waits for time. |
| F-26 | Medium | `sdkconfig.defaults` | Secrets stored plaintext in NVS; no secure boot, flash encryption or debug lockdown. | Documented production hardening and residual risk R2 (not enabled: irreversible eFuse changes). |
| F-27 | Low | `src/main.rs` | BLE advertising never stops; no provisioning window. | Addressed in 0.4.0 (F-48). |

### Quality and governance

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-28 | Medium | `src/main.rs` | Unit tests inside the production file, containing hard-coded URLs, IPs and password-like literals: triggers scanner alarms and makes the file untestable off-device. | Logic moved into a library crate; tests moved to `tests/`; scanner config separates sources and tests. |
| F-29 | Low | (none) | No SECURITY policy, PR template, `.editorconfig`, `rust-toolchain.toml`, changelog or architecture documentation. | Added. LICENSE and CODEOWNERS are owner decisions. |
| F-30 | Low | `README.md` | Documented the insecure behaviour as features and described a workflow that did not exist. | Rewritten. |

## Review of 0.2.0 against current stable releases (resulting in 0.3.0)

Versions were checked against the registries and release notes on 2026-12-11 (sources in
[BUILD-AND-TEST.md](BUILD-AND-TEST.md#sources-read-14-dec-2026)).

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-31 | High | `Cargo.toml` | Moving to the newest ESP crates (`esp-idf-svc` 0.54.2) cannot work: `esp32-nimble` 0.13.0 (latest) requires `esp-idf-svc ^0.53.0`, and two `esp-idf-sys` versions cannot share one Cargo graph (`links` key). | Kept the newest set that resolves; reasons and exit paths documented; validator fails on duplicate `esp-idf-*` versions; Dependabot skips the 0.54 line. |
| F-32 | Medium | `.cargo/config.toml`, workflow | 0.2.0 pinned a nightly. A stable toolchain cannot use the unstable `build-std` that the Tier-3 target needs without `RUSTC_BOOTSTRAP`. Nightlies from 2026-10-08 hit an internal compiler error building `std` for this target (rust-lang/rust#164177, open when checked). | Pinned stable **1.100.1** with `RUSTC_BOOTSTRAP=1` scoped to the firmware step (R11); pinned-nightly fallback and a manual `rust_toolchain` input. |
| F-33 | Medium | `.cargo/config.toml` | **self-found:** `build-std` in a global `[unstable]` table forced the unstable feature on host tests, clippy and rustfmt. | Replaced by `cargo fw`, `fw-dev` and `fw-flash` aliases. |
| F-34 | Medium | `.cargo/config.toml` | **self-found:** the linker was set under a `cfg(target_os)` table; the rustc book and the esp-rs template use the explicit triple. | Explicit `[target.riscv32imac-esp-espidf]` table. |
| F-35 | Medium | `.cargo/config.toml` | **self-found:** ESP-IDF pinned to v5.5.5, already superseded. | v6.0.3; v6.1.1 selectable by input (R12). |
| F-36 | Medium | `sdkconfig.defaults` | ESP-IDF 6 defaults to picolibc, which needs a matching `--cfg espidf_picolibc` for `std`; Kconfig also silently ignores unknown symbols. | `CONFIG_LIBC_NEWLIB=y`; CI step that verifies the generated `sdkconfig` (REQ-BLD-004). |
| F-37 | Medium | `build.yml` | **self-found:** `ubuntu-latest` became Ubuntu 26.04 in September 2026. | Pinned `ubuntu-24.04`; validator rejects `ubuntu-latest`. |
| F-38 | Low | `build.yml` | **self-found:** `actions/cache@v5` (latest v6) and a third-party toolchain action on a moving ref. | `actions/cache@v6`; toolchain installed with `rustup`; validator rejects the action. |
| F-39 | Low | `build.yml` | `workflow_dispatch` had no way to try another ESP-IDF or Rust version; inputs would be a script-injection vector if interpolated. | Two optional inputs, passed through `env`, validated against an allow-list. |
| F-40 | Low | `build.yml` | No cache for ESP-IDF sources and tools (10-20 minutes per run). | `.embuild` cached by ESP-IDF version and lock/config hash. |
| F-41 | Low | `Cargo.toml` | Edition 2021, no MSRV, resolver 2. | Edition 2024, `rust-version = "1.100"`, resolver 3. |
| F-42 | Low | `docs/BUILD-AND-TEST.md` | **self-found:** claims about GitHub SHA-256 support were not verified when written. | The GitHub SHA-256 preview date and "existing repositories stay SHA-1" are confirmed; an unverified `actions/checkout` claim was removed. |
| F-43 | Info | tool pins | `ldproxy` 0.3.5, `espflash` 4.7.0 and `cargo-audit` 0.23.0, chosen earlier from memory, were checked and are the latest. | No change. |

## Review of 0.3.0 for write-once provisioning, WPA3/WPA2 and CNSA (resulting in 0.4.0)

Requests: set WPA3 or WPA2; load the SSID, its key and the target only on first use, with any later change
requiring a reset; align cryptography with CNSA 1.0 or better where possible. "Target" is read as the telemetry
endpoint (URL). "Reset" is read as a physical factory reset; a plain reboot does not unlock.

| ID | Sev | File | Finding | Resolution (0.4.0) |
|----|-----|------|---------|--------------------|
| F-44 | High | `src/firmware.rs`, `config.rs` | Any paired BLE client could rewrite the SSID, passphrase and telemetry URL at any time, for the life of the device (CWE-284, CWE-345): a once-trusted or compromised client could repoint telemetry or move the device to another network. | Write-once lifecycle: values are staged in RAM; one validated `commit` persists them (marker last) and locks; every later write is rejected; reboot stays locked; only a physical factory reset reopens it (REQ-PROV-005, -008, -009). |
| F-45 | Medium | `status.rs` | No choice of WPA3 versus WPA2: the station threshold was "WPA2 or better", so a WPA2-only access point was always acceptable even where WPA3 was intended. | `wifi_mode` characteristic, `wpa3` default with a WPA3 threshold, `wpa2` only by explicit choice, locked with the rest (REQ-PROV-007, REQ-SEC-002). |
| F-46 | Medium | `config.rs` | A 64-digit hex string was accepted as a passphrase in every mode, but SAE takes a password, not a raw key. | Accepted only in `wpa2` mode; cross-field rule enforced at commit. |
| F-47 | Medium | `firmware.rs`, contract | The telemetry URL characteristic was readable, letting any paired client learn the target. | All configuration characteristics are write-only (REQ-SEC-009; validator enforces it). |
| F-48 | Medium | `firmware.rs` | BLE advertising never stopped (R3 in earlier revisions). | Advertising starts only while unprovisioned and stops after commit; not started on a locked boot. |
| F-49 | Medium | `firmware.rs` | The Wi-Fi driver was given the NVS partition, so it may keep its own plaintext copy of the SSID and passphrase outside the application's control *(unverified, depends on the esp-idf-svc behaviour)* . | `None` is passed, so the driver keeps its configuration in RAM; the factory reset erases the whole NVS partition. Effect on RF calibration storage not verified. |
| F-50 | Medium | `firmware.rs` | A reset needs a physical gesture, and holding BOOT (GPIO9) at reset selects the ROM download mode. | Hold 10 s **while running**; stalled-loop clamp; wait for release before restart (REQ-SEC-008). |
| F-51 | Low | `build.yml` | Artifact checksums were SHA-256 only (CNSA 1.0 requires SHA-384). | `SHA384SUMS` added (SHA-256 kept for convenience) (REQ-CRY-002). |
| F-52 | Medium | `sdkconfig.defaults`, `build.yml` | TLS hardening was not configured and the CI check could only confirm settings that were present: a disabled setting whose symbol does not exist would pass unnoticed. | TLS 1.2/1.3, client only, no ChaCha20-Poly1305, DTLS or renegotiation; CI check in three tiers that reports "confirmed off", "enabled" (fail) or "symbol does not exist"; handshake evidence moved to HAT-5. |
| F-53 | Medium | contracts, docs | No statement of what the collector must enforce: the client API in use cannot pin cipher suites, so CNSA-style TLS depends on the server. | `collectorTlsPolicy` in the telemetry contract (AES-256-GCM, SHA-384, secp384r1, certificate sizes, excluded families), validated by CI; gap G3. |
| F-54 | Low | `validate_contracts.py` | **self-found:** `unsafe` blocks were not required to carry a safety argument. | Every `unsafe` block needs a `SAFETY:` comment; only `firmware.rs` may contain one; the library keeps `#![forbid(unsafe_code)]`. |
| F-55 | Info | docs | CNSA 1.0 cannot be met end to end on this platform: BLE pairing (P-256, AES-128), WPA2/WPA3-Personal (CCMP-128), ESP32-C6 flash encryption (XTS-AES-128) and Secure Boot (RSA-3072 or ECDSA-256 only) all fall short or are unverified; no post-quantum algorithm was found. | [CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md) with algorithm inventory and gap register G1 to G11; WPA3-Enterprise 192-bit identified as the supported CNSA-aligned Wi-Fi route. |
| F-56 | Low | `README.md`, `OPERATIONS.md` | Devices flashed with 0.3.x have no commit marker and would silently become unprovisioned. | Upgrade note: re-provision; stale values are ignored (REQ-PROV-006). |

## Review of 0.4.0: BLE layer, STAMP/STPA analysis (resulting in 0.5.0)

Requests: replace the BLE layer if necessary; review and update tests, contracts, documentation and source; add a
STAMP/STPA analysis; revise the package to minimise losses. The loss-oriented findings come from
[STPA-ANALYSIS.md](STPA-ANALYSIS.md) and carry its UCA or loss-scenario ID.

| ID | Sev | File | Finding | Resolution (0.5.0) |
|----|-----|------|---------|--------------------|
| F-57 | Medium | `firmware.rs` | The indicator toggled GPIO4, which pin guides list as a strapping pin (MTMS) and a default JTAG pin: a load on it can change how the chip boots (LS-10). The comment in the code said it avoided strapping pins. | Indicator on GPIO10; a unit test keeps it out of the strapping, JTAG, USB and flash sets (REQ-HMI-002). The pin lists come from third-party guides; check the datasheet. |
| F-58 | Medium | `firmware.rs` | **self-found:** `PinDriver::input(pin)` was called with one argument, but the current `esp-idf-hal` documentation shows `input(pin, pull)`: a likely compile error that depends on the release. | GPIO through the ESP-IDF C API in `platform.rs`. |
| F-59 | High | `firmware.rs` | The reset button was sampled once per main-loop iteration with a 1 s credit cap. A POST to a hanging collector blocks the loop for its 10 s timeout, so a real 10 s hold needed about 100 s (LS-3, UCA-4.1). | Own `hmi` task, 100 ms period (REQ-SEC-014). |
| F-60 | Medium | `firmware.rs` | **self-found:** the factory reset did not take the commit lock and left the old configuration running from RAM, with Wi-Fi up, for up to 30 s (LS-4, UCA-2.5, UCA-4.4). | Reset takes the lock, erases first, then wipes RAM (passphrases overwritten); the main loop stops Wi-Fi (REQ-SEC-013). |
| F-61 | Medium | `config.rs` | Staged values lived until reboot, so a commit could use values another connection had written (LS-2, UCA-2.7). | `clear_staged` on every connection start and end (REQ-PROV-010). |
| F-62 | Medium | `firmware.rs` | No limit on pairing attempts; one passkey per boot (LS-1, UCA-1.2). | `PairingGuard` lock-out with doubling, passkey rotation, one connection at a time (REQ-SEC-010). |
| F-63 | Medium | adapters, `sdkconfig.defaults` | Bonding was on and bonds were persisted in NVS, so a once-paired client kept its authorisation across reboots, outliving the per-boot passkey (UCA-1.3). | No bonding, `CONFIG_BT_NIMBLE_NVS_PERSIST=n` (forbidden by CI), `AuthReq::Bond` removed (REQ-SEC-012). |
| F-64 | Medium | `firmware.rs` | The persisted data was not read back, and a failed write could leave the marker behind (LS-5, UCA-2.3). | Read-back and comparison; marker removed on mismatch (REQ-PROV-012). |
| F-65 | Medium | `firmware.rs` | A wrong passphrase was retried every 5 s for ever, with a blocking 2 s delay (LS-6, UCA-3.6). | Exponential back-off 5 s to 5 min (REQ-REL-001); blocking delay removed. |
| F-66 | Low | contract, `status.rs` | The status `unprovisioned` did not say whether a commit would succeed, and rejections had one generic error (UCA-2.6, UCA-3.11). | `unprovisioned:ready/missing/invalid`, ATT error codes 128-142 (REQ-PROV-011, REQ-GATT-002). Contract 3.0.0. |
| F-67 | Medium | `firmware.rs` | Advertising was stopped up to 5 s after a commit and a connected client was left connected (LS-11, UCA-3.1, UCA-3.2). | Decision every 500 ms; raw adapter terminates the connection (REQ-SEC-009). |
| F-68 | Medium | `firmware.rs` | The BLE rules sat inside library-specific callbacks and could not be tested or moved to another library (UCA-5.5). | `gatt.rs` profile (REQ-GATT-001..003), thin adapters, 14 new profile tests. |
| F-69 | Low | `firmware.rs` | **self-found:** `unsafe` blocks were spread through the orchestration file. | All `unsafe` in `platform.rs` and `ble_idf.rs`; the validator rejects it elsewhere. |
| F-70 | Info | `docs/BUILD-AND-TEST.md` | **self-found:** `nimble-rs` was described as a newer wrapper from the esp-idf maintainers with a different API. Its documentation calls it a work in progress, async, with its own NimBLE host build. | Corrected in BUILD-AND-TEST; evidence in BLE-LAYER.md. |
| F-71 | Info | `docs/BLE-LAYER.md` | The `esp32-nimble` constraint: replacement was asked for "if necessary". It is not necessary to run the demo; it is necessary only to reach `esp-idf-svc` 0.54. A blind replacement would add unverified `unsafe` on the attacker-reachable side. | Replacement written and made **opt-in**; default unchanged; gated cut-over (BLE-LAYER.md). |
| F-72 | Medium | `ble_wrapper.rs` | **self-found, unverified:** name (14 bytes) and 128-bit UUID (18 bytes) in one legacy payload need 32 of 31 bytes; this is also what the original code did (LS-9, UCA-3.4). | Raw adapter splits them; HAT-18; R21. |
| F-73 | Low | contract | Whether the HTTP client follows a redirect to cleartext or another host is unknown (LS-7, UCA-3.9). | `redirectPolicy` in the telemetry contract 1.3.0; HAT-5 case (e); R20. |
| F-74 | Low | `build.yml` | Artifacts of pull-request builds were named like releases (LS-8, UCA-5.1). | Artifact named with the commit; `BUILD-INFO.txt` states the event; documented rule (REQ-BLD-006). |
| F-75 | Low | `build.yml` | The sdkconfig check did not guard the BLE bond setting or the connection limit. | `BT_NIMBLE_NVS_PERSIST` forbidden, `BT_NIMBLE_MAX_CONNECTIONS=1` advisory. |

## Review of 0.5.0 and the enterprise Wi-Fi request (resulting in 0.6.0)

Requests: review and update; let the user request WPA2-Enterprise or WPA3-Enterprise at first use and load a P-384
PEM chain, a P-384 PKCS#8 PEM key and its passphrase once, with any change needing a reset; fix the build error
`cannot find espidf in embuild`. The 0.5.0 archive that was reviewed is the one uploaded after the CI run.

| ID | Sev | File | Finding | Resolution (0.6.0) |
|----|-----|------|---------|--------------------|
| F-76 | High | `Cargo.toml` | The build script calls `embuild::espidf::sysenv::output()`, which exists only with embuild's `espidf` feature. Build scripts are compiled for the host, where esp-idf-sys (the crate that normally switches the feature on) is not in the graph, so every host `cargo test` and `cargo clippy` failed with E0433 (CI run 48813903479). The host-tests job, and therefore the firmware job that needs it, could never pass. **Introduced in 0.1.0 and hidden until the first CI run.** | `embuild = { version = "0.33", features = ["espidf"] }`; the validator fails without the feature (REQ-BLD-007); troubleshooting row in BUILD-AND-TEST. |
| F-77 | Low | repository root | The 0.5.0 archive contained five Rust files at the root (`contract_consistency.rs`, `factory_reset.rs`, `provisioning_lifecycle.rs`, `provisioning_validation.rs`, `telemetry_and_status.rs`): stale 0.4.0 copies of tests that belong in `tests/`. Cargo ignores them, so nothing failed, but they are dead and misleading, and an earlier zip overlay had already left a stale `tests/config_updates.rs` behind. | Removed from the package; delete them in the repository (`git rm`); the validator rejects any root Rust file except `build.rs` (REQ-BLD-008). |
| F-78 | Medium | `src/contract.rs` | **self-found while extending the modes:** the NVS read buffer for the mode was 8 bytes, too small for `wpa3-enterprise` (15 characters plus the terminator). Reading it back would have failed and every enterprise commit would have been undone by the read-back check. | 16 bytes; the validator checks that the buffer holds the longest mode name. |
| F-79 | Medium | `src/storage.rs` | **self-found:** `read_all` filled fixed arrays on the stack. With a 6 KB chain and a 2 KB key the commit callback (`persist_config`, on the 6 KiB NimBLE host task stack) would overflow its stack. | Strings and blobs are read into heap buffers (REQ-ENT-003, UCA-2.14). |
| F-80 | Medium | `src/storage.rs` | **self-found:** `persist_config` never removed keys. A leftover `wifi_pass` from an interrupted personal attempt would make an enterprise read-back (and a later boot) see a mixed configuration and fault, or the reverse. | Keys that do not belong to the committed mode are removed before the marker is written (UCA-2.13). |
| F-81 | Medium | `src/config.rs` | A mode could only mean a passphrase: `DeviceConfig` had no place for enterprise credentials, `missing_fields` and `prepare_commit` assumed a password, and `from_stored` could not represent them. | `EnterpriseCredentials`, mode-dependent required fields, a credential-mix rule, `StoredValues` / `from_stored_values` (the personal `from_stored` and `stored_matches` remain as wrappers). REQ-PROV-013, REQ-PROV-014. |
| F-82 | Medium | new `pem.rs`, `der.rs`, `enterprise.rs` | **new attack surface:** untrusted multi-kilobyte PEM and DER now reach a parser. | Strict PEM and base64, a bounded DER reader that returns `None` instead of panicking (truncation and byte-flip sweeps in the tests), size caps, only P-384 / ECDSA-SHA-384 and PBES2 AES-256 accepted (REQ-ENT-001, REQ-ENT-002). |
| F-83 | Medium | `src/platform.rs`, `src/firmware.rs` | The supplicant keeps pointers to the credentials and `start_wifi` is retried every cycle on failure, so a naive implementation leaks a copy each time. | Set-up and enable are done once per boot; the buffers are intentionally leaked once (UCA-3.18). |
| F-84 | Medium | `sdkconfig.defaults` | Software P-384 handshakes can starve the idle task longer than the default 5 s task watchdog (ESP-IDF's enterprise example warns about large certificates). | `CONFIG_ESP_TASK_WDT_TIMEOUT_S=20`; to be measured (HAT-20, HAT-24). |
| F-85 | Medium | gap | The device cannot detect a wrong key passphrase or a key that does not belong to the certificate, and the write-once rule makes that costly. | `scripts/check_enterprise_credentials.py` (decrypts, compares, verifies signatures and validity; run on good and bad sets) (R27). |
| F-86 | Low | `src/ble_wrapper.rs` | Four new characteristics need UUID literals (the `uuid128!` macro needs literals). | Added; the validator compares them with the contract and `contract.rs`. |
| F-87 | Info | docs | `esp-rs/esp-idf-svc` was archived on 19 Sep 2026 and moved into the `esp-rs/esp-idf` monorepo. | Noted in BUILD-AND-TEST; releases still come from crates.io. |
| F-88 | Info | docs | Not verified: the supplicant call sequence and its length conventions, the Kconfig symbol names, `PmfConfiguration` in the wrapper, `EspNvs::set_raw`, device mbedTLS support for PBES2/SHA-384/AES-256 keys, the WPA3-Enterprise behaviour of the `WPA2Enterprise` threshold. | Listed in ENTERPRISE-WIFI.md section 8 and R31; HAT-20 to HAT-24. |

## Review of 0.6.0: RAII and the hardware key store (resulting in 0.7.0)

Requests: use RAII where required; if the enterprise P-384 private key is collected, store it in the device's
hardware-protected key store, make sure it never leaves it, make enterprise Wi-Fi rely on and use it, and make changing
the key a personality reset in which everything is entered again over Bluetooth.

| ID | Sev | File | Finding | Resolution (0.7.0) |
|----|-----|------|---------|--------------------|
| F-89 | High | whole design | **The requested key store does not exist for this key on this chip.** The ESP32-C6 has no ECDSA peripheral, its ECC accelerator and the TEE secure storage handle P-256 at most, the digital-signature peripheral is RSA only, and the Wi-Fi supplicant takes the key as a buffer, so even a hardware-resident key could not be used by EAP-TLS. 0.6.0 stored the key and its passphrase in plaintext NVS without saying so (UCA-1.11, LS-16). | The requirement is **not** claimed. A key-store policy gate measures the device's protection (`none`, `encrypted-at-rest`, `hardware-resident`), compares it with what the build requires, and refuses enterprise material below it at the first write (ATT 156). The default build requires `hardware-resident`, so **enterprise modes are refused on the ESP32-C6 by default**; `allow-software-key` and `insecure-lab` are explicit, weaker choices. Evidence and options: [KEY-PROTECTION.md](KEY-PROTECTION.md). REQ-KEY-001 to -003, R32. |
| F-90 | High | `storage.rs` | **self-found:** a failed or aborted commit left the key blob, the passphrase and other values in NVS (the marker was removed, the rest stayed as "stray values, ignored") (UCA-2.16, LS-17). | `Transaction` with RAII rollback in the library, driven by a store trait and tested with failure injection at every write, an early return and a panic (REQ-RAII-003). |
| F-91 | Medium | `config.rs`, `pem.rs` | **self-found:** secrets were plain `String`s: chunked appends could reallocate and leave stale partial copies of the key in the heap; `normalize_pem` made an unscrubbed copy; scrubbing was a hand-written function called from three `Drop` impls (UCA-2.17, LS-18). | `SecretString` (scrubbed whole buffer, no reallocation, redacted `Debug`, constant-time equality), `normalize_pem_secret` (no intermediate copy), `ScrubOnDrop` and `SecretBuf` for buffers (REQ-RAII-001, -002). The hand-written `scrub` is gone and the validator forbids it. |
| F-92 | Medium | `storage.rs`, `ble_idf.rs` | **self-found:** NVS read buffers and the BLE write payload buffer were dropped without scrubbing. | `SecretBuf` and `ScrubOnDrop` (REQ-RAII-002). |
| F-93 | Medium | `firmware.rs` | **self-found:** the main loop cloned the whole configuration, key and passphrase included, **every 500 ms**, and the shared state kept a copy for the life of the device. | One copy at session start, scrubbed when the closure returns; the shared copy is released once the Wi-Fi session owns its own (REQ-RAII-006). |
| F-94 | Medium | `platform.rs` | **self-found:** the supplicant credentials were copied into memory leaked on purpose and two global once-flags recorded "already set up", so they outlived a reset and leaked on a retried start (UCA-3.19). | `SupplicantCredentials` (clear from the supplicant, then scrub and release), owned by `WifiSession`, which stops the station first (REQ-RAII-004). No leak, no global flag; the validator forbids both. |
| F-95 | Medium | `ble_common.rs`, adapters | **self-found:** `connected()` / `disconnected()` were paired calls from two callbacks; a host reset (which sends no disconnect event) left staged secrets in RAM (UCA-2.18). | `ConnectionScope` in a slot: the clean-up runs when the scope is dropped, including on a host reset or a replaced connection (REQ-RAII-005). |
| F-96 | Low | `platform.rs` | GPIO helpers were free functions, so a pin was never given back. | `OutputPin` and `InputPin` reset the pin on drop; the radio adapters stop advertising on drop. |
| F-97 | Info | docs, R28 | **self-found:** 0.6.0 said the RADIUS server certificate's validity was "probably not enforced". The supplicant has a time-check switch (`esp_eap_client_set_disable_time_check`) whose default is not stated; if it is on, the association may fail for lack of a trusted time. | Corrected in R28 and ENTERPRISE-WIFI.md; HAT-24 decides it; the firmware does not touch the switch. |
| F-98 | Low | `der.rs` | A type named `KeyProtection` (the PKCS#8 envelope) collided in meaning with the new key-store `KeyProtection`. | Renamed `der::Pkcs8Protection`; the three uses of "key protection" are listed in KEY-PROTECTION.md section 10. |
| F-99 | Info | `sdkconfig.defaults.secure` | The only way to make `encrypted-at-rest` true burns eFuses; ESP-IDF's HMAC-NVS example generates and burns a key on first boot if the block is empty. | Opt-in overlay with **no** default eFuse block, so the build fails until a block is chosen; the validator keeps the default `sdkconfig.defaults` free of anything that burns (R35). |

## Review of 0.7.0: the TEE vault and the errors found (resulting in 0.8.0)

Requests: remove the RSA logic; on Bluetooth let the user have the TEE draw an AES-256 KEK from its TRNG; decrypt the uploaded
P-384 PEM key with its passphrase, convert it to DER, encrypt it with AES-256-GCM under the KEK and a fresh IV, store it, and
decrypt it at boot so the unit can join Wi-Fi; update the whole package and check it for errors. The uploaded archive was
reviewed from the file itself (a text rendering of it had lost some characters, but the archive was intact).

| ID | Sev | File | Finding | Resolution (0.8.0) |
|----|-----|------|---------|--------------------|
| F-100 | High | tests/provisioning_lifecycle.rs | A `match field` over the eight `ConfigField` variants has four arms and no catch-all: compile error E0004, **present since 0.6.0**, so the test file (and with it `cargo test`) could not build. Found by the new exhaustiveness check, which flags exactly this line in the 0.7.0 archive and nothing else | explicit (field, value) pairs instead of a `match`; `check_exhaustive_matches` in the validator |
| F-101 | High | whole design | 0.7.0 stored the enterprise key and its passphrase together in NVS and the commit never decrypted the key, so a wrong passphrase was committed and could not be detected | the key is decrypted at the commit and stored only as an AES-256-GCM ciphertext; the passphrase is never stored; a wrong passphrase is refused (REQ-VAULT-003, REQ-VAULT-004) |
| F-102 | Medium | README.md, docs/OPERATIONS.md | Both stated "BLE contract 4.0.0" (the contract was 4.1.0 since 0.7.0) | corrected (now 5.0.0); `check_stale_documentation` compares every stated contract version with the contract |
| F-103 | Low | docs | ARCHITECTURE named `BleContext::connected` / `disconnected` and `firmware::start_wifi` (replaced in 0.7.0); SECURITY-AND-COMPLIANCE said GPIO4 drives the indicator (GPIO10 since 0.5.0); the traceability matrix named the removed callbacks | corrected; the same check lists the phrases that must not come back |
| F-104 | Medium | design (**self-found**) | The first reference model for this design refused a key without an embedded public point. OpenSSL 3 writes PKCS#8 EC keys **without** it (the 80-byte DER), so every OpenSSL key would have been rejected. Found when real OpenSSL fixtures were generated | the embedded point is compared with the leaf certificate **when present** (ATT 159); otherwise the key is accepted and the limit is stated (R27, `check_enterprise_credentials.py`) |
| F-105 | Medium | design (**self-found**) | A KEK that had encrypted once and whose commit then failed would encrypt a possibly different key on the retry: AES-GCM breaks if an IV repeats. Separately, the TEE storage API itself reused one stored IV per key before ESP-IDF 5.5.4 (CVE-2026-144469 as reported) | one encryption per KEK, enforced by the vault and by the commit (a used KEK whose commit does not complete is destroyed); a KEK lives for one connection (REQ-VAULT-002, T25) |
| F-106 | Medium | src/enterprise.rs | The PBKDF2 iteration count had a lower bound but no upper one; the key is now decrypted in software inside the BLE commit, where a hostile count would stall the BLE host task | 1000 to 20000, checked when the key is uploaded (ATT 153) (R38, HAT-33) |
| F-107 | Low | scripts/validate_contracts.py | The validator did not check that matches on the project's enums are exhaustive or that imports resolve, so F-100 shipped | two static checks added, tested against the 0.7.0 archive and against deliberate breaks |
| F-108 | Info | docs | The master-branch `esp_tee_sec_stg_keygen` tool lists `ecdsa_p384` as a key type, while the ESP32-C6 TEE documentation names only secp256r1 | recorded as an open question for Espressif (KEY-PROTECTION.md section 2); it would not change the supplicant limit |
| F-109 | Info | components/kek_vault | A TEE key created with the write-once flag cannot be deleted (the keygen tool documents it), but the personality reset must delete the KEK | the shim's note: the KEK must not be created write-once; HAT-30 checks deletion |

## Review of 0.8.0 and the in-progress 0.9.0: standards and STPA loss review of the Embassy rewrite (resulting in 0.9.0)

Scope: the 0.8.0 package as uploaded, the 0.9.0 working tree built on it (the Embassy rewrite: library and firmware
code), and the documents, which had been updated for the code in only four of eleven files. Method: the validator
script (it listed the drift below at the start of this review), a re-read of the firmware headers, the standards
mapping of [SECURITY-AND-COMPLIANCE.md](SECURITY-AND-COMPLIANCE.md) and the CNSA gap register re-run against the new
runtime, and a re-run of the STPA losses, hazards, control structure and unsafe control actions
([STPA-ANALYSIS.md](STPA-ANALYSIS.md)). All findings are **self-found** (the reviewer wrote the package). Nothing was
compiled or run.

### Documentation that did not match the code

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-110 | High | `.github/workflows/build.yml`, docs | The 0.8.0 workflow had only `workflow_dispatch`, although README, OPERATIONS and BUILD-AND-TEST said that every push and pull request is built and that only artifacts of a push to `main` may be flashed. F-02 had fixed this in 0.2.0; it **regressed** and no check noticed. | 0.9.0 triggers on push to `main`, pull requests and manual dispatch; the validator checks the triggers (REQ-BLD-007). |
| F-111 | High | REQUIREMENTS-TRACEABILITY.md | The matrix listed three tests that no longer exist, lacked 77 tests that do, and did not define ten requirement IDs that the source uses (REQ-EMB-001 to -006, REQ-STORE-001 and -004, REQ-TEL-003, REQ-VAULT-007). | the unit-test lists are regenerated from the test names; new requirements and sections added; the validator fails on any difference (342 tests, 83 requirements). |
| F-112 | Medium | SECURITY-AND-COMPLIANCE.md, ENTERPRISE-WIFI.md, CNSA-ALIGNMENT.md, OPERATIONS.md | The risks R41 to R47 and gap G12 that the code and four finished documents cite were not defined anywhere; HAT-35 onwards did not exist; the threat model, control mapping, hardening list and HAT-25 to HAT-34 still described ESP-IDF, NVS, NimBLE, `sdkconfig` and ESP-TEE. | all rewritten for 0.9.0; R41 to R47, G12 and HAT-35 to HAT-39 defined; the stale-documentation check now covers the whole set. |
| F-113 | Medium | README.md, OPERATIONS.md | Both described the FreeRTOS / ESP-IDF build, `RUSTC_BOOTSTRAP`, the `tee` and `ble-idf` features, BLE contract 5.0.0 (it is 5.1.0), and 0.8.0 factory-reset commands (`erase-parts ... nvs`). | rewritten; an upgrade note says that a 0.8.x device must be provisioned again and flash erased. |
| F-114 | Low | BUILD-AND-TEST.md | "25 test files" counted helper files as tests (21 test files, 4 helpers, 342 tests). | corrected. |
| F-115 | Low | CNSA-ALIGNMENT.md | The 0.8.0 text said the C TLS library had already removed DHE and static ECDH. That was a statement about the ESP-IDF library and does not carry over to `mbedtls-rs` (Mbed TLS 3.x), whose compiled-in suites were not inspected. | removed; the collector's refusal of DHE and CBC is the control, and G3 says so. |
| F-116 | Low | scripts/validate_contracts.py | The stale-documentation check flagged `src/fw/storage.rs`, a legitimate 0.9.0 file, because 0.8.0 had `src/storage.rs`. | the pattern excludes `fw/storage.rs`. |

### Design and risk findings (new in 0.9.0; recorded, not all closed)

| ID | Sev | Where | Finding | Resolution |
|----|-----|-------|---------|------------|
| F-117 | High | `src/fw/https.rs` | `mbedtls-rs` checks certificate validity dates only if a wall clock is installed; the hook is **not installed** (its API was not read), so an expired server certificate would be accepted. | **Open** (R44). The firmware gates the session on a set clock; HAT-5 case (b) and HAT-38 show the effect; closing it needs the hook and the `Clock`. |
| F-118 | High | whole firmware | No `Cargo.lock`; seven crates are `*` placeholders; `esp-radio` is a release candidate; nothing in `src/fw/` has been type-checked; `mbedtls-rs` is C underneath. | **Open** (R46). CI refuses to build without the lock file; a lock-file job and a forbidden-dependency check exist; the first build is expected to need fixes. |
| F-119 | High | design | ESP-TEE, which held the KEK in 0.8.0, needs ESP-IDF and does not exist under `esp-hal`. The replacement derives the KEK in the HMAC peripheral from an eFuse key: weaker (any code on the device can ask for it, SHA-256 only, read protection not checkable by the firmware). | Recorded with the owner decision (KEY-PROTECTION.md section 8; R32, R35, R40, R47, G12); HAT-30, HAT-34. |
| F-120 | Medium | design | 0.8.0 ran the PBKDF2 inside the BLE callback (seconds of work). On one cooperative executor that starves the BLE host, the reset button and the watchdog supervisor. | The commit is a resumable state machine with a yield between slices and a generation counter (REQ-EMB-001..003); the slice time is unmeasured (R38, HAT-33). |
| F-121 | Medium | design | A cooperative executor fails silently: a task that never awaits stops all the others without a crash. | A liveness supervisor feeds the hardware watchdog only while every task reports (REQ-EMB-004, UCA-6.1 to -6.3, LS-23); HAT-36. |
| F-122 | Medium | `src/kvstore.rs` | NVS is gone; the replacement is new, hand-written code whose crash safety rests on tests against a RAM model of flash. | Marker written last, CRC-32, read-back, two slots, power loss injected at every operation (REQ-STORE-001..004); **the hardware proof is HAT-37**. |
| F-123 | Medium | `src/fw/telemetry.rs` | SNTP is unauthenticated, and the device's clock decides certificate lifetimes. | Answer checks and a plausibility floor (REQ-EMB-005); **Open** (R41, G8): use an internal time source. |
| F-124 | Medium | `src/fw/storage.rs` | A flash erase or write stops instruction fetch, so nothing runs during a commit's slot write, the handle write or a reset's erases; the duration is unmeasured. | **Open** (R42); HAT-39. |
| F-125 | Low | `src/fw/boot.rs` | With `panic = "abort"` no `Drop` runs on a panic, and a reset does not clear RAM; no boot-time scrub exists. | **Open** (R43); accepted for a demo. |
| F-126 | Medium | `src/fw/wifi.rs` | The `esp-radio` enterprise configuration type and field names are guesses (the 0.17 type was `EapClientConfig`). | **Open** (R45); HAT-20, HAT-21, HAT-24, HAT-32. |
| F-127 | Info | `partitions.csv` | The partition table adds `app_cfg` and `kek_slot`; the firmware refuses to run when either is missing or the wrong size; the validator checks alignment, overlap and size against the code. | no change needed; HAT-29 case (iv). |

### The standards review in one paragraph

Against ISO/IEC 27001:2022 Annex A, NIST SP 800-53 Rev. 5, PCI DSS 4.0.1 (by analogy), CIS Controls v8, GO-ITS, CCCS
guidance and IEEE software practice, the host-side controls (validation, write-once lifecycle, secrets handling,
transactional storage, traceability, static checks) are **implemented and tested on the host**; the controls that
depend on the firmware wiring are **unverified**; and four are **gaps or partial** for stated reasons: the TLS date
check (R44), the unresolved dependency set and missing component inventory (R46), time synchronisation (R41), and
logging and update (R6, R7). CNSA 1.0: the enterprise key is sealed with AES-256-GCM, artifact hashes are SHA-384, and
the new gap is G12 (the HMAC peripheral is SHA-256 only). TSSA and CSA Group: no safety function is claimed, and a
watchdog reset is not a safety architecture. None of this is an attestation; confirm the clause-level mapping with your
standards owner.

## Not changed, owner decision needed

- **Resolve the dependency set once** (R46): run the `generate_lock` workflow or `cargo update`, review `cargo tree -d`,
  replace the `*` requirements, commit `Cargo.lock`, fix the compile errors of `src/fw/*.rs` (each file's header says
  where to look first).
- **Install the TLS wall-clock hook** (R44) and replace the placeholder `certs/collector-ca.pem` with your P-384 CA (R4, G4).
- **The key store** ([KEY-PROTECTION.md](KEY-PROTECTION.md#8-options-and-the-decisions-that-are-yours)): the 0.7.0 requirement
  (hardware-resident) is not met on the ESP32-C6 (R32). Decide: accept `hw-sealed` with its weaker vault (R40, R47, G12),
  use a chip or module with a real TEE or secure element, or keep enterprise Wi-Fi unavailable. If accepted, decide who burns the eFuse
  key, per board or per batch (R35).
- **WPA3-Enterprise 192-bit** (the CNSA-aligned Wi-Fi mode): built but never run; it needs an enterprise access point and a
  RADIUS server (G1, HAT-20, HAT-21). Open questions in ENTERPRISE-WIFI.md section 9: 192-bit versus 128-bit
  WPA3-Enterprise, the origin of the RADIUS trust anchor (R30), the extra identity field, the PBKDF2 iteration floor.
- **Mutual TLS** and **pinned suites** on the device (G3, R5).
- **Secure Boot v2 (RSA-3072), flash encryption, debug lock-down**: irreversible eFuse decisions (R2, R14, R36).
- **An internal time source** (R41, G8).
- **Application-layer protection of the passphrase over BLE** (G2) or a wired provisioning bench.
- **LICENSE**, **CODEOWNERS** and branch protection (require `contracts`, `host-tests` and `firmware` on `main`),
  and the security contact in `SECURITY.md`.
- **Run the hardware acceptance tests**, first HAT-30 (the eFuse key and the HMAC peripheral), then HAT-35 to HAT-39
  (heap, watchdog, power loss, clock, flash stalls), before any field use.
- **STPA review:** a workshop with security, operations and the device owner (R18).
- **Typos at commit** (R25), **artifact signing** (R26) and **redirect behaviour** (R20) need decisions or tests.
- **Server certificate validity** (R28) needs HAT-24 and then a trusted time source or an explicit decision about the
  radio driver's time check.
