# Build and test

Practice: IEEE 1012 (verification and validation), IEEE 828 (configuration management). Read
[What was and was not verified](#what-was-and-was-not-verified) before trusting any claim in this package.

## Version baseline (resolved 2026-12-14)

The first `Cargo.lock` (390 packages, made by the `generate_lock` run) resolved every requirement. Three of the
resolved versions were wrong for this firmware and `Cargo.toml` now constrains them; the rest are pinned to what
was resolved.

| Item | Requirement | Why |
|------|-------------|-----|
| Rust | stable **1.100.1**, edition 2024, target `riscv32imac-unknown-none-elf` (Tier 2) | `esp-radio` 1.0.0-rc.0 requires Rust 1.100.0 or newer |
| `esp-hal` / `esp-radio` / `esp-rtos` | 1.3 / 1.0.0-rc.0 (a **release candidate**) / 0.5 | resolved 1.3.0 / 1.0.0-rc.0 / 0.5.0 |
| `embassy-executor` | **0.10** | `esp-rtos` 0.5 runs embassy-executor 0.10. The first lock had 0.9.1 *and* 0.10.0: our tasks would have been built for a different executor than the one that runs them |
| `trouble-host` | **0.7** | `esp-radio` 1.0.0-rc.0 implements the controller traits of `bt-hci` 0.9. `trouble-host` 0.8 (the first lock) uses `bt-hci` 0.10, so the host and the controller would not match; 0.7 uses `bt-hci` 0.9 (its manifest on GitHub) |
| `embassy-net` | **0.9** | 0.8 pulled `heapless` 0.8.0 with eight RustSec "unsound" advisories; 0.9 uses `heapless` 0.9 (as the esp-hal `embassy_dhcp` example does) |
| `heapless` | **0.9.4** | the first release without RUSTSEC-2026-0574 to -0582 |
| `embassy-time` / `embassy-sync` / `embassy-futures` | 0.5.1 / 0.9 / 0.1 | resolved 0.5.2 / 0.9.0 / 0.1.2 |
| `esp-alloc` / `esp-println` / `esp-storage` / `esp-bootloader-esp-idf` | 0.12 / 0.19 / 0.11 / 0.7 | resolved |
| `mbedtls-rs` | 0.4 | resolved 0.4.0. Its `mbedtls-rs-sys` 0.4 lists `esp-idf-sys`, `embuild`, `bindgen` and `cmake` (build tooling and an ESP-IDF target); the firmware job's forbidden-dependency step shows whether any of it is built for this target |
| `aes-gcm`, `static_cell`, `critical-section`, `log` | 0.10, 2.1, 1.2, 0.4.17 | resolved 0.10.3, 2.1.1, 1.2.0, 0.4.35 |
| `espflash` / `cargo-audit` | 4.7.0 / 0.23.0 | carried over from 0.8.0 |

**`Cargo.lock` must be generated again** after this change (the requirements moved): delete it, run the workflow with
`generate_lock`, commit the artifact. `scripts/validate_contracts.py` fails if the lock has two versions of
`embassy-executor`, `bt-hci`, `esp-hal`, `esp-radio`, `embassy-time` or `embassy-net-driver`.

## The toolchain and the target

`riscv32imac-unknown-none-elf` is a Tier 2 target: the standard `core` and `alloc` for it come from a rustup
component. So the firmware needs **no `-Zbuild-std`, no `RUSTC_BOOTSTRAP`, no nightly, no `rust-src`, no
`ldproxy`, no C toolchain download** (all of which the 0.8.0 ESP-IDF target needed). `rust-toolchain.toml`
installs the target; `.cargo/config.toml` adds `-Tlinkall.x` (the esp-hal linker scripts, seen in its examples)
and the `cargo fw` aliases.

## Build the firmware

```bash
rustup show                                  # installs 1.100.1 and the target from rust-toolchain.toml
cargo install espflash --version 4.7.0 --locked
cargo fw --locked                            # release build; the `fw` alias is in .cargo/config.toml
```

`cargo fw` is `build --release --target riscv32imac-unknown-none-elf --bin esp32c6-embassy-demo`. On any
other target the binary is a stub that prints a hint and exits 2, which is what lets the host tools work.

Flash and watch the console (the runner uses the partition table of this repository):

```bash
cargo fw-flash --locked
```

A merged image for a flasher at offset 0 is made by CI with `espflash save-image --chip esp32c6 --merge
--partition-table partitions.csv` (the flags are **unverified** for espflash 4.x).

### Partitions and the eFuse key

`partitions.csv` adds two data partitions, `app_cfg` (16 KiB, the configuration store) and `kek_slot` (4 KiB,
the handle of the key-encryption key). The firmware reads the partition table at boot and refuses to run if
either is missing or the wrong size. **Enterprise Wi-Fi needs the eFuse HMAC key** of
[KEY-PROTECTION.md](KEY-PROTECTION.md#6-building-the-hardware-vault-everything-here-is-unverified): without it
the vault probe fails, the key-store level is `none` and enterprise credentials are refused.

## Cargo.lock: generated once

1. On a machine with network access run the workflow *Build ESP32-C6 Embassy Firmware* by hand with
   `generate_lock` ticked, or locally `cargo update`.
2. Look at `cargo tree -d`: two versions of `esp-hal`, `esp-radio` or `embassy-executor` in the graph is a
   bug, and the versions of the `esp-*` crates and the `embassy-*` crates must move together.
3. Replace the `*` requirements in `Cargo.toml` with the resolved versions, commit `Cargo.lock`.
4. Every other CI run builds with `--locked` and **fails without the lock file**.

## Unit tests (host, no hardware, no ESP toolchain)

```bash
cargo test --locked --lib --tests
cargo test --locked --features insecure-lab --lib --tests
python3 scripts/validate_contracts.py
python3 scripts/pbes2_reference.py
python3 scripts/vault_reference.py
```

The library is `no_std` + `alloc`; the integration tests under `tests/` link `std`. 21 test files and 4 helper
files, 342 tests, including the **RAM NOR flash with power-loss injection** (`tests/common/flash.rs`) and the test doubles for
the HMAC peripheral, the handle sector and the RNG (`tests/hmac_vault_flow.rs`).

### Where tests live and how they are named

Unit tests live under `tests/`, never in `src/` (`validate_contracts.py` fails otherwise). Every test is
named `req_<area>_<nnn>_<behaviour>`; [REQUIREMENTS-TRACEABILITY.md](REQUIREMENTS-TRACEABILITY.md) lists every
test and the validator fails when a test is missing from it, or listed and absent.

### Keeping code-quality scanners quiet

`sonar-project.properties` analyses `src` and `tests` separately and excludes hardware wiring from coverage.
Test fixtures use synthetic hosts, addresses and passphrases only.

## CI jobs (`.github/workflows/build.yml`)

| Job | Does | Runs when |
|-----|------|-----------|
| `contracts` | `validate_contracts.py`, the Python references | every push to `main`, every pull request, manual |
| `lockfile` | `cargo generate-lockfile`, uploads `Cargo.lock` | manual with `generate_lock` |
| `host-tests` | fmt and clippy (advisory), unit tests under default features and `insecure-lab` | as above |
| `audit` | `cargo-audit` on `Cargo.lock` | as above |
| `firmware` | `cargo fw --locked`, the **forbidden-dependency check** (no ESP-IDF, FreeRTOS or `esp32-nimble` crate in the firmware graph), images, SHA-384 and SHA-256 sums, build record, upload | after `contracts` and `host-tests` |

Triggers: **0.8.0 had only `workflow_dispatch`**, although its documentation said that pushes and pull requests
were built; 0.9.0 has `push` to `main`, `pull_request` and `workflow_dispatch`, and the validator checks it.
Flash only artifacts of a push to the protected `main` branch (REQ-BLD-006).

### Object format

The build record names the repository object format (`git rev-parse --show-object-format`), so that an
artifact from a SHA-256 repository is not confused with one from a SHA-1 repository.

## Engineering practices

Pinned runner image and toolchain; `--locked` builds; no `unsafe` except the C library shim `src/fw/libc_shim.rs` (`memchr` for the Mbed TLS C code; every block carries a `SAFETY:` comment; the library forbids `unsafe`, `src/main.rs` only allows the lint for macro expansions); no `unwrap`/`expect`; no `Box::leak`; secrets only in scrubbed
owners; unit tests outside `src/`; every requirement traced to a test, a CI check, an inspection or a hardware
acceptance test; STPA kept consistent by the validator.

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| `cargo ... --locked` fails: "the lock file needs to be updated" | `Cargo.toml` changed since `Cargo.lock` was made: regenerate it, see [Cargo.lock: generated once](#cargolock-generated-once) |
| Errors in `src/fw/*.rs` about names that do not exist | expected on the first build; each file's header lists what was **not** verified, and [BLE-LAYER.md](BLE-LAYER.md#identifiers-to-check-first-when-a-build-fails) lists the BLE names |
| `undefined symbol` or a linker error about `linkall.x` | `.cargo/config.toml` rustflags are not applied: build with `cargo fw`, not `cargo build` |
| The device parks at boot with "the partition table is unusable" | flashed without `partitions.csv` (`espflash ... --partition-table partitions.csv`) |
| Enterprise commit refused with ATT 156 | the vault probe failed: the eFuse HMAC key is not programmed (`espefuse summary`) |
| No telemetry | `certs/collector-ca.pem` is still the placeholder, or the clock is not set, or the TLS setup in `fw/https.rs` is not completed (R44, R45) |

## What was and was not verified

| Check | Status in the environment that produced this package |
|-------|------|
| `python3 scripts/validate_contracts.py` (layout, contracts against constants, Cargo and toolchain, workflow, hygiene, traceability, STPA, **static import and exhaustive-match checks for Rust**) | **ran, passed** |
| `scripts/pbes2_reference.py` (1088 cases against `hashlib`, `hmac`, `pbkdf2` and an AES reference, plus the stepper twin) | **ran, passed** |
| `scripts/vault_reference.py` (the known answer of the hardware vault, with `cryptography`) | **ran, passed** |
| `scripts/check_enterprise_credentials.py` on OpenSSL-generated P-384 credentials | **ran**: PASS for good files, FAIL for a wrong passphrase |
| Syntax of every `.rs` file (tree-sitter-rust parse, no error nodes; 58 files in `src/` and `tests/`) | **ran, passed** (re-run on the final tree, 2026-12-14) |
| `cargo build`, `cargo test`, `cargo clippy`, `cargo fmt` | **not run**: no Rust toolchain and no access to crates.io |
| Resolution of the dependency versions | **not done** (R46) |
| The firmware build for `riscv32imac-unknown-none-elf` | **not run** |
| Anything on hardware | **not run** |

So the Rust in `tests/` and in the library is syntactically valid and its imports and enum matches were
checked by script, but **it has never been type-checked or executed**; the expected values in the tests that
matter (PBKDF2, the vault known answer, the SNTP times, the CRC) were computed independently in Python. The
files in `src/fw/` use APIs of crates that could not be read in full: see the header of each file.

## Sources (read 14 Dec 2026)

- esp-hal repository, `examples/wifi/embassy_dhcp` and `examples/ble/bas_peripheral`: <https://github.com/esp-rs/esp-hal/tree/main/examples>
- esp-hal release notes (esp-radio 1.0.0-rc.0 requires esp-hal 1.3 and Rust 1.100.0): <https://github.com/esp-rs/esp-hal/releases>
- esp-radio `EapClientConfig` (0.17): <https://docs.espressif.com/projects/rust/esp-radio/0.17.0/esp32c6/esp_radio/wifi/struct.EapClientConfig.html>
- trouble documentation (security and pairing): <https://embassy.dev/trouble/>
- `mbedtls-rs` README: <https://github.com/esp-rs/mbedtls-rs/blob/main/mbedtls-rs/README.md>
