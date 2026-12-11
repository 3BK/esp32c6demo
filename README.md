# ESP32-C6 FreeRTOS Rust Demo

Rust firmware for the **ESP32-C6-DevKitC-1-N8** (8 MB flash, Wi-Fi 6 / BLE 5) built on
**ESP-IDF** and **FreeRTOS** through `esp-idf-svc` and `esp32-nimble`.

On first use the device advertises a BLE provisioning service (`ESP32C6-PROV`). After an authenticated
pairing, a provisioning client stages the Wi-Fi SSID, the Wi-Fi security mode and its credentials, and an HTTPS
telemetry target, then sends one **commit**. The mode is **WPA3-Personal** by default, or **WPA2-Personal**, or
**WPA2-Enterprise** or **WPA3-Enterprise (192-bit)** with EAP-TLS, for which the client uploads an identity, a
**P-384 certificate chain**, an **encrypted P-384 PKCS#8 key** and the key's passphrase
([docs/ENTERPRISE-WIFI.md](docs/ENTERPRISE-WIFI.md)). The device validates everything together, stores it in NVS and
**locks**: from then on every change is refused until a physical factory reset. The device then joins Wi-Fi,
synchronises time over SNTP and posts a small JSON telemetry sample to the target.

> **Status:** demo / reference firmware. It handles no cardholder data and implements no safety function.
> Cryptography is aligned with CNSA 1.0 **where the platform allows**; the gaps are listed in
> [docs/CNSA-ALIGNMENT.md](docs/CNSA-ALIGNMENT.md). Hazards were analysed with STAMP/STPA
> ([docs/STPA-ANALYSIS.md](docs/STPA-ANALYSIS.md)). Read [Security and compliance](docs/SECURITY-AND-COMPLIANCE.md)
> before using it beyond a lab. **This package has not been compiled or run on hardware** by its author; see
> [docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md#verification-status-of-this-package-at-hand-off).

## Repository layout

| Path | Purpose |
|------|---------|
| `src/lib.rs`, `config.rs`, `contract.rs`, `enterprise.rs`, `pem.rs`, `der.rs`, `gatt.rs`, `guard.rs`, `status.rs`, `telemetry.rs`, `reset.rs` | Pure Rust logic (validation, enterprise credential checks, PEM and DER reading, write-once lifecycle, BLE profile rules, pairing lock-out and back-off, status strings, payloads, policy, reset timer). Builds and tests on a normal host. |
| `src/main.rs`, `firmware.rs`, `storage.rs`, `platform.rs` | ESP-IDF wiring (main loop, Wi-Fi, NVS, SNTP, HTTPS, button and indicator). Compiled only for the ESP-IDF target. |
| `src/ble_common.rs`, `ble_wrapper.rs`, `ble_idf.rs` | BLE adapters: the default on the `esp32-nimble` crate and an opt-in one on ESP-IDF's own NimBLE host ([docs/BLE-LAYER.md](docs/BLE-LAYER.md)). |
| `tests/` | All unit tests (kept out of production sources). |
| `contracts/` | JSON contracts for the BLE provisioning interface and the telemetry POST. |
| `scripts/validate_contracts.py` | CI consistency checks (contracts, constants, lockfile, workflow, docs, traceability, STPA). |
| `scripts/check_enterprise_credentials.py` | **Run before the enterprise upload**: the device's credential rules plus the checks it cannot make (passphrase, key/certificate match). |
| `.github/workflows/build.yml` | CI: contracts, host tests, dependency audit, firmware build, artifacts with SHA-384 checksums. |
| `docs/` | Architecture, STPA analysis, BLE layer, enterprise Wi-Fi, build and test, security and compliance, CNSA alignment, traceability, operations, review findings. |

## Platform baseline

| | |
|---|---|
| Rust | stable **1.100.1**, edition 2024 (see the `RUSTC_BOOTSTRAP` note below) |
| RTOS / SDK | ESP-IDF **v6.0.3** (FreeRTOS and NimBLE as bundled), newlib C library |
| Crates | `esp-idf-svc` 0.53, `esp32-nimble` 0.13 (the newest set that resolves; see [BUILD-AND-TEST](docs/BUILD-AND-TEST.md#version-baseline-checked-2026-12-11)) |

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
target requires. The Rust project does not support that outside building the standard library, so it is scoped to
the firmware build only and documented in
[docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md#the-stable-toolchain-and-rustc_bootstrap), which also describes the
pinned-nightly fallback.

Run the unit tests on your workstation (no hardware, no ESP-IDF, no `RUSTC_BOOTSTRAP`):

```bash
cargo test --lib --tests
```

## Provisioning in one minute (first use only)

1. Open the serial console. The firmware prints `BLE pairing passkey: NNNNNN`; use the latest one.
2. Connect to `ESP32C6-PROV` with a BLE client and pair using that passkey (pairing is not bonded).
3. In the **same connection** write UTF-8 strings: SSID, passphrase, optionally the mode (`wpa3` or `wpa2`; default
   `wpa3`), and an `https://` telemetry URL. You may rewrite any of them until you commit; if the connection drops,
   they are discarded.
4. Read the status: it must say `unprovisioned:ready`.
5. Write `commit` to the commit characteristic. The device validates, stores, reads back and locks; advertising stops.
6. The device joins Wi-Fi and reports to the collector; check the collector.

Five failed pairing sessions in a row suspend advertising for a minute or more (see OPERATIONS).

**Changing anything later requires a factory reset:** hold the **BOOT button for 10 seconds** while the firmware is
running, and release it when the console says so. The indicator on GPIO10 blinks fast while unprovisioned, slowly
when locked. Full procedure and hardware acceptance tests:
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## BLE interface (contract 4.0.0)

All characteristics require an encrypted and authenticated link. Configuration characteristics are write-only.

| Characteristic | UUID | Access |
|----------------|------|--------|
| Service | `4fafc201-1fb5-459e-8fcc-c5c9c331914b` | |
| SSID | `beb5483e-36e1-4688-b7f5-ea07361b26a8` | Write |
| Passphrase | `beb5483e-36e1-4688-b7f5-ea07361b26a9` | Write |
| Wi-Fi mode (`wpa3` / `wpa2` / `wpa3-enterprise` / `wpa2-enterprise`) | `beb5483e-36e1-4688-b7f5-ea07361b26ac` | Write |
| EAP identity (enterprise) | `beb5483e-36e1-4688-b7f5-ea07361b26ae` | Write |
| Certificate chain, PEM, leaf first, appended in chunks (enterprise) | `beb5483e-36e1-4688-b7f5-ea07361b26af` | Write |
| Encrypted PKCS#8 key, PEM, appended in chunks (enterprise) | `beb5483e-36e1-4688-b7f5-ea07361b26b0` | Write |
| Key passphrase (enterprise) | `beb5483e-36e1-4688-b7f5-ea07361b26b1` | Write |
| Telemetry URL | `beb5483e-36e1-4688-b7f5-ea07361b26aa` | Write |
| Commit (`commit`) | `beb5483e-36e1-4688-b7f5-ea07361b26ad` | Write |
| Status | `beb5483e-36e1-4688-b7f5-ea07361b26ab` | Read / Notify |

Status values: `unprovisioned:ready`, `unprovisioned:missing:<fields>`, `unprovisioned:invalid:<reason>`, `fault`,
`disconnected`, `connecting:<ssid>`, `connected:<ipv4>`, `connected`. Rejected writes return ATT errors that say why
(table in [docs/OPERATIONS.md](docs/OPERATIONS.md#status-values-and-att-error-codes-ble-contract-400)).
Limits and rules: [`contracts/ble-provisioning-contract.json`](contracts/ble-provisioning-contract.json); the telemetry
request and the collector TLS policy: [`contracts/http-telemetry-contract.json`](contracts/http-telemetry-contract.json).

## Cargo features

| Feature | Effect |
|---------|--------|
| *(default)* | WPA3, WPA2, WPA2-Enterprise or WPA3-Enterprise only; `https://` telemetry only. This is what CI releases. |
| `insecure-lab` | Also allows open Wi-Fi and `http://` URLs. Lab use only; never published by CI. |
| `ble-idf` | **Experimental.** Use ESP-IDF's NimBLE host directly instead of the `esp32-nimble` crate. Never compiled or run by its author; CI builds it but never uploads it. See [docs/BLE-LAYER.md](docs/BLE-LAYER.md). |

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [STAMP / STPA analysis](docs/STPA-ANALYSIS.md)
- [BLE layer: decision, adapters, cut-over](docs/BLE-LAYER.md)
- [Enterprise Wi-Fi: WPA2/WPA3-Enterprise with P-384 credentials](docs/ENTERPRISE-WIFI.md)
- [Build and test](docs/BUILD-AND-TEST.md)
- [Security and compliance](docs/SECURITY-AND-COMPLIANCE.md)
- [CNSA alignment and gap register](docs/CNSA-ALIGNMENT.md)
- [Requirements traceability](docs/REQUIREMENTS-TRACEABILITY.md)
- [Operations and hardware acceptance tests](docs/OPERATIONS.md)
- [Review findings and how they were resolved](docs/REVIEW-FINDINGS.md)
- [Changelog](CHANGELOG.md) and [security policy](SECURITY.md)
