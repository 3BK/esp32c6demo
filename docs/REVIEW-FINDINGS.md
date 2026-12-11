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
[BUILD-AND-TEST.md](BUILD-AND-TEST.md#sources-read-11-dec-2026)).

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

## Not changed, owner decision needed

- **WPA3-Enterprise 192-bit** (the CNSA-aligned Wi-Fi mode): needs certificate provisioning and an enterprise
  access point (G1).
- **Custom CA bundle** with a P-384 CA, **mutual TLS**, **pinned suites** on the device (G3, G4, R5).
- **Secure Boot v2 (RSA-3072), flash and NVS encryption, debug lock-down**: irreversible eFuse decisions.
- **Application-layer protection of the passphrase over BLE** (G2) or a wired provisioning bench.
- **LICENSE**, **CODEOWNERS** and branch protection (require `contracts`, `host-tests` and `firmware` on `main`),
  and the security contact in `SECURITY.md`.
- **BLE layer:** decide how to leave the `esp32-nimble` constraint (F-31) before the ESP-IDF 6.0 line reaches end
  of support.
- **Dependency review:** `Cargo.lock` is unchanged apart from the package version; `cargo-audit` runs in CI but was
  not run during this review.
