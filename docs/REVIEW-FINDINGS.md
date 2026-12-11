# Review findings for 0.1.0 and their resolution

Reviewed: the original `esp32c6demo-main` package (11 files), read from the uploaded archive.
Severity: **High** = breaks the build or is remotely exploitable; **Medium** = weakens security or
robustness; **Low** = quality, governance or documentation.
Evidence is by inspection. Items marked *(unverified)* could not be confirmed by running the build.

## Build and CI

| ID | Sev | File | Finding | Resolution (0.2.0) |
|----|-----|------|---------|--------------------|
| F-01 | High | `.cargo/config.toml` | Linker set to `riscv32-esp-elf-gcc` with `-C default-linker-libraries`. esp-idf-sys/embuild expect `ldproxy`, and that GCC is not on `PATH` outside an exported espup environment. The workflow's diagnostic steps (printing `export-esp.sh`, searching for the compiler) suggest linker discovery was an open problem *(unverified)*. | `ldproxy` linker, `build-std`, `espidf_time64`, `MCU` and pinned `ESP_IDF_VERSION`, as in the esp-rs template. |
| F-02 | High | `.github/workflows/build.yml` | `workflow_dispatch` only: no build on push or pull request. | Triggers on push to `main`, pull requests and manual dispatch; concurrency control. |
| F-03 | Medium | `.github/workflows/build.yml` | `GIT_DEFAULT_HASH: sha256` set for the whole job: forces SHA-256 `git init`, wrong for an existing SHA-1 repository and unnecessary for a SHA-256 one. | Removed; object format is recorded instead. |
| F-04 | Medium | `.github/workflows/build.yml` | `permissions` included `pull-requests: write`, which nothing uses. | `contents: read` only. |
| F-05 | Medium | `.github/workflows/build.yml` | `espup` installed for a RISC-V ESP-IDF build that does not need it; `espup` and `espflash` unpinned; `cargo build` without `--locked`. | `ldproxy` and `espflash` pinned and cached; `--locked` build. |
| F-06 | Medium | `.github/workflows/build.yml` | Debug steps dump `export-esp.sh` and filtered environment variables into public logs. | Removed; a short tool-version step replaces them. |
| F-07 | Low | `.github/workflows/build.yml` | `upload-artifact@v4`, no `if-no-files-found`, no job timeouts, no checksums or build record. | `@v7`, `error` on empty upload, timeouts, `SHA256SUMS`, `BUILD-INFO.txt`, `Cargo.lock` copy. |
| F-08 | Medium | `.cargo/config.toml`, `README.md` | `-Z build-std` existed only on the CI command line, so the README's `cargo build` instructions could not work locally. | `build-std` in config; README rewritten. |
| F-09 | Medium | (none) | No dependency audit, no Dependabot, no component inventory in artifacts. | `cargo-audit` job, `dependabot.yml`, `Cargo.lock` shipped with artifacts. |

## Source and contracts

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-10 | High | `src/main.rs` | Default telemetry URL and a test value are the literal text `[http://...](http://...)` (markdown link syntax pasted from rendered text), not valid URLs. The default could never post. | Defaults removed; validator rejects the pattern; regression test. |
| F-11 | Medium | `contracts/http-telemetry-contract.json` | `$schema` is `[https://...](https://...)`: not a valid URI, breaks schema tooling. | Plain URL; checked in CI. |
| F-12 | High | `src/main.rs` | A BLE write longer than the NVS read buffer (URL over 255 bytes, SSID over 63, passphrase over 127) is persisted; on the next boot `get_str(..)?` fails and `main` returns: persistent boot failure until NVS is erased (CWE-20, CWE-400). | Validation on write (limits per contract); tolerant load; REQ-PROV-004/006. |
| F-13 | High | `src/main.rs` | Errors from `apply_wifi_config_if_needed` and `ensure_wifi_connected` use `?` in the main loop. An SSID or passphrase that does not fit the Wi-Fi types ends the main task: remotely triggered denial of service. | Errors are logged and the loop continues; invalid values are rejected earlier. |
| F-14 | Medium | `src/main.rs` | `expect("config mutex poisoned")` panics. | Poison-tolerant lock. |
| F-15 | Medium | `src/main.rs` | Unbounded `mpsc` channel; worker stack of 4096 bytes with logging; main-task stack left at the default. | Bounded queue (8); 8 KiB worker stack; `CONFIG_ESP_MAIN_TASK_STACK_SIZE=8192`. |
| F-16 | Medium | `src/main.rs` | HTTP status logged but never checked; no request timeout. | 10 s timeout; only 2xx is success. |
| F-17 | Low | `src/main.rs` | Telemetry JSON built with `format!` and no escaping (safe today only because the device id is a constant). | Identifier sanitised; tested. |
| F-18 | Low | `src/main.rs` | Leftover comment `// or Arc::new(ch) ...`; redundant `TryInto` import; three near-identical write handlers (duplication). | One `bind_config_write` helper; imports cleaned. |
| F-19 | Low | `contracts/ble-provisioning-contract.json` | `format_wifi_status` can emit plain `connected`, which the contract did not list. | Added to `allowedValues`; tested. |

## Security

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-20 | High | `src/main.rs` | BLE provisioning had no pairing, encryption or authentication: anyone in range could write Wi-Fi settings and read the URL (CWE-306, CWE-319). | Secure Connections with MITM and bonding, per-boot random passkey on the console, `*_ENC`/`*_AUTHEN` on all characteristics, legacy pairing off. |
| F-21 | High | `src/main.rs` | Telemetry over plain HTTP by default; HTTPS impossible because `use_global_ca_store: false` and no certificate bundle (CWE-319, CWE-295). | HTTPS-only, certificate bundle, `https` required by validation and contract. |
| F-22 | Medium | `src/main.rs` | An empty passphrase selected an open network; no length rules (CWE-521). | Passphrase policy; open networks only with `insecure-lab`. |
| F-23 | Medium | `src/main.rs` | `WIFI_SSID`/`WIFI_PASS` read with `option_env!` and compiled into the image and CI artifact (CWE-798, CWE-540). | Removed; hygiene check forbids build-time configuration. |
| F-24 | Medium | `src/main.rs` | Logged the full telemetry URL (may carry tokens) and derived `Debug` on a struct holding the passphrase (CWE-532). | Redacting `Debug`, URL redaction; URL credentials rejected (CWE-522). |
| F-25 | Medium | `src/main.rs`, `sdkconfig.defaults` | No time source, so certificate validity could not be enforced. | SNTP, `CONFIG_MBEDTLS_HAVE_TIME_DATE`, HTTPS waits for time. |
| F-26 | Medium | `sdkconfig.defaults` | Secrets stored plaintext in NVS; no secure boot, flash encryption or debug lockdown. | Documented production hardening and residual risk R2 (not enabled: irreversible eFuse changes). |
| F-27 | Low | `src/main.rs` | BLE advertising never stops; no provisioning window. | Documented (R3). |

## Quality and governance

| ID | Sev | File | Finding | Resolution |
|----|-----|------|---------|------------|
| F-28 | Medium | `src/main.rs` | Unit tests inside the production file, containing hard-coded URLs, IPs and password-like literals: triggers scanner alarms and makes the file untestable off-device. | Logic moved into a library crate; tests moved to `tests/`; scanner config separates sources and tests. |
| F-29 | Low | (none) | No LICENSE, SECURITY policy, CODEOWNERS, PR template, `.editorconfig`, `rust-toolchain.toml`, changelog or architecture documentation. | Added (except LICENSE and CODEOWNERS: owner decisions). |
| F-30 | Low | `README.md` | Documented the insecure behaviour as features and described a workflow that did not exist. | Rewritten. |

## Not changed, owner decision needed

- **LICENSE:** choose one; none was supplied.
- **CODEOWNERS and branch protection:** require the `contracts`, `host-tests` and `firmware` jobs on `main`.
- **Security contact** in `SECURITY.md`.
- **Hardening items R1-R9** in [SECURITY-AND-COMPLIANCE.md](SECURITY-AND-COMPLIANCE.md).
- **Dependency review:** `Cargo.lock` is unchanged apart from the package version; `cargo-audit` runs in CI but was not run during this review.
