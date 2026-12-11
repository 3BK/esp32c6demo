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

## Quick start

Prerequisites: `rustup`, a C toolchain, `cmake`, `ninja`, `python3` with `venv`, `git`, `libclang`
(the ESP-IDF build downloads its own RISC-V GCC and ESP-IDF sources through `embuild`).

```bash
cargo install ldproxy espflash --locked      # one-time tools
cargo build --release                        # target, build-std, MCU and ESP-IDF version come from .cargo/config.toml
espflash flash --monitor --chip esp32c6 target/riscv32imac-esp-espidf/release/esp32c6-freertos-demo
```

Run the unit tests on your workstation (no hardware, no ESP-IDF):

```bash
cargo test --target x86_64-unknown-linux-gnu --lib --tests
```

Change `x86_64-unknown-linux-gnu` to your host triple on other platforms. Details:
[docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md).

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
