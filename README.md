# ESP32-C6 FreeRTOS Rust Demo

Rust firmware for the **ESP32-C6-DevKitC-1-N8** (8 MB flash, Wi-Fi 6 / BLE 5) built on
**ESP-IDF** and **FreeRTOS** through `esp-idf-svc` and `esp32-nimble`.

The device advertises a BLE provisioning service (`ESP32C6-PROV`). After an authenticated
pairing, a provisioning client writes the Wi-Fi SSID, the Wi-Fi passphrase and an HTTPS
telemetry URL. The device stores them in NVS, joins Wi-Fi, synchronises time over SNTP and
posts a small JSON telemetry sample to the configured endpoint.

> **Status:** demo / reference firmware. It handles no cardholder data and implements no
> safety function. See [Security and compliance](docs/SECURITY-AND-COMPLIANCE.md) before using
> it beyond a lab.

## Repository layout

| Path | Purpose |
|------|---------|
| `src/lib.rs`, `config.rs`, `contract.rs`, `status.rs`, `telemetry.rs` | Pure Rust logic (validation, status strings, payloads, policy). Builds and tests on a normal host. |
| `src/main.rs`, `src/firmware.rs` | ESP-IDF wiring (BLE, Wi-Fi, NVS, SNTP, HTTPS). Compiled only for the ESP-IDF target. |
| `tests/` | All unit tests (kept out of production sources). |
| `contracts/` | JSON contracts for the BLE provisioning interface and the telemetry POST. |
| `scripts/validate_contracts.py` | CI consistency checks (contracts, constants, lockfile, traceability). |
| `.github/workflows/build.yml` | CI: contracts, host tests, dependency audit, firmware build, artifacts. |
| `docs/` | Architecture, build and test, security and compliance, traceability, operations, review findings. |

## Platform baseline

| | |
|---|---|
| Rust | stable **1.100.1**, edition 2024 (see the `RUSTC_BOOTSTRAP` note below) |
| RTOS / SDK | ESP-IDF **v6.0.3** (FreeRTOS and NimBLE as bundled), newlib C library |
| Crates | `esp-idf-svc` 0.53, `esp32-nimble` 0.13 (the newest set that resolves; see [BUILD-AND-TEST](docs/BUILD-AND-TEST.md#version-baseline-checked-2026-12-11)) |

The full table, including what is newer but cannot be used yet and why, is in
[docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md).

## Quick start

Prerequisites: `rustup`, a C toolchain, `cmake`, `ninja`, `python3` with `venv`, `git`, `libclang`
(the ESP-IDF build downloads its own RISC-V GCC and ESP-IDF sources through `embuild`).
`rustup` installs the pinned stable toolchain and `rust-src` from `rust-toolchain.toml`.

```bash
cargo install ldproxy espflash --locked      # one-time tools
export RUSTC_BOOTSTRAP=1                     # needed to build std for this Tier-3 target on stable Rust
cargo fw --locked                            # release build for the ESP32-C6 (alias, see .cargo/config.toml)
cargo fw-flash                               # build, flash and open the serial monitor
```

`RUSTC_BOOTSTRAP=1` lets a stable Rust use the unstable `-Zbuild-std` feature the `riscv32imac-esp-espidf`
target requires. The Rust project does not support that outside building the standard library, so it is
scoped to the firmware build only and documented in [docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md#the-stable-toolchain-and-rustc_bootstrap),
which also describes the pinned-nightly fallback.

Run the unit tests on your workstation (no hardware, no ESP-IDF, no `RUSTC_BOOTSTRAP`):

```bash
cargo test --lib --tests
```

## Provisioning in one minute

1. Open the serial console. The firmware prints `BLE pairing passkey: NNNNNN` (new on every boot).
2. Connect to `ESP32C6-PROV` with a BLE client and pair using that passkey.
3. Write the SSID, the passphrase and an `https://` telemetry URL (UTF-8) to the characteristics.
4. Watch the status characteristic: `connecting:<ssid>` then `connected:<ipv4>`.

Full procedure, factory reset and hardware acceptance tests: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## BLE interface (contract 1.1.0)

All characteristics require an encrypted and authenticated link.

| Characteristic | UUID | Access |
|----------------|------|--------|
| Service | `4fafc201-1fb5-459e-8fcc-c5c9c331914b` | |
| SSID | `beb5483e-36e1-4688-b7f5-ea07361b26a8` | Write |
| Passphrase | `beb5483e-36e1-4688-b7f5-ea07361b26a9` | Write |
| Telemetry URL | `beb5483e-36e1-4688-b7f5-ea07361b26aa` | Read / Write |
| Wi-Fi status | `beb5483e-36e1-4688-b7f5-ea07361b26ab` | Read / Notify |

Validation limits and allowed values are in
[`contracts/ble-provisioning-contract.json`](contracts/ble-provisioning-contract.json); the
telemetry request is in [`contracts/http-telemetry-contract.json`](contracts/http-telemetry-contract.json).

## Cargo features

| Feature | Effect |
|---------|--------|
| *(default)* | WPA2-or-better Wi-Fi only; `https://` telemetry only. This is what CI releases. |
| `insecure-lab` | Also allows open Wi-Fi and `http://` URLs. Lab use only; never published by CI. |

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Build and test](docs/BUILD-AND-TEST.md)
- [Security and compliance](docs/SECURITY-AND-COMPLIANCE.md)
- [Requirements traceability](docs/REQUIREMENTS-TRACEABILITY.md)
- [Operations and hardware acceptance tests](docs/OPERATIONS.md)
- [Review findings for 0.1.0 and how they were resolved](docs/REVIEW-FINDINGS.md)
- [Changelog](CHANGELOG.md) and [security policy](SECURITY.md)
