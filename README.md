# ESP32-C6 Embassy Rust Demo

Rust firmware for the **ESP32-C6-DevKitC-1-N8** (8 MB flash, Wi-Fi 6 / BLE 5) built on **`esp-hal`**, **`esp-rtos`** and
the **Embassy** executor. There is **no FreeRTOS and no ESP-IDF** in the firmware (version 0.9.0 replaced the ESP-IDF
runtime of 0.8.0; see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)).

On first use the device advertises a BLE provisioning service (`ESP32C6-PROV`). After an authenticated pairing, a
provisioning client stages the Wi-Fi SSID, the Wi-Fi security mode and its credentials, and an HTTPS telemetry target,
then sends one **commit**. The mode is **WPA3-Personal** by default, or **WPA2-Personal**, or **WPA2-Enterprise** or
**WPA3-Enterprise (192-bit)** with EAP-TLS. For those the client first sends `kek-init`, which makes the device draw a
random 256-bit *handle*; the **HMAC peripheral derives an AES-256 key-encryption key (KEK) from an eFuse key and that
handle** (the KEK is never returned), and the client then uploads an identity, a **P-384 certificate chain**, an
**encrypted P-384 PKCS#8 key** and the key's passphrase ([docs/ENTERPRISE-WIFI.md](docs/ENTERPRISE-WIFI.md)). At the
commit the device decrypts the key with the passphrase (in slices, so the other tasks keep running), checks it,
**encrypts it with AES-256-GCM under the KEK**, and stores only that ciphertext and the handle; the passphrase and the
key are never stored, and at boot the vault derives the KEK again and opens the ciphertext so the unit can join Wi-Fi.
**The enterprise modes are refused unless the board has the eFuse HMAC key** (a manufacturing step, irreversible): a key
*used* inside a key store is impossible on the ESP32-C6 ([docs/KEY-PROTECTION.md](docs/KEY-PROTECTION.md)). The device
validates everything together, writes it to a two-slot flash store and **locks**: from then on every change is refused
until a physical factory reset. The device then joins Wi-Fi, synchronises time over SNTP and posts a small JSON
telemetry sample to the target.

> **Status:** demo / reference firmware. It handles no cardholder data and implements no safety function.
> Cryptography is aligned with CNSA 1.0 **where the platform allows**; the gaps are listed in
> [docs/CNSA-ALIGNMENT.md](docs/CNSA-ALIGNMENT.md). Hazards were analysed with STAMP/STPA
> ([docs/STPA-ANALYSIS.md](docs/STPA-ANALYSIS.md)). Read [Security and compliance](docs/SECURITY-AND-COMPLIANCE.md)
> before using it beyond a lab.
>
> **Known gaps after the first firmware build:** mode `wpa3` cannot connect with esp-radio 1.0.0-rc.0 (R49), and
> telemetry is off until the mbedtls-rs 0.4 TLS configuration is written (R50).
>
> **What was and was not verified.** The library (all rules) was checked by a validator script, by Python reference
> implementations and by a syntax parse; it has **never been compiled or unit-tested** because the environment that
> produced it had no Rust toolchain. **Nothing in `src/fw/` (the wiring to `esp-hal`, `esp-radio`, `trouble-host` and
> `mbedtls-rs`) has been type-checked or run**, `Cargo.lock` must be **regenerated** after the dependency corrections, and the TLS date check is **not enabled**
> (R44). See [docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md#what-was-and-was-not-verified) and the residual risks
> R39, R44, R45 and R46.

## Repository layout

| Path | Purpose |
|------|---------|
| `src/lib.rs`, `config.rs`, `contract.rs`, `enterprise.rs`, `vault.rs`, `hmac_vault.rs`, `pbes2.rs`, `pem.rs`, `der.rs`, `gatt.rs`, `guard.rs`, `keystore.rs`, `kvstore.rs`, `secret.rs`, `txn.rs`, `status.rs`, `telemetry.rs`, `clock.rs`, `watchdog.rs`, `reset.rs` | Pure `no_std` Rust logic (validation, enterprise credential checks, the vault flows and sealed-key record, software PBES2 decryption in slices, the GATT profile, the two-slot configuration store, the clock, task liveness). Unit-tested on the host. |
| `src/main.rs`, `src/fw/*.rs` | The firmware: `esp-hal` + `esp-rtos` + Embassy tasks (boot, BLE, Wi-Fi, SNTP and HTTPS telemetry, button and indicator, supervisor, flash access, the hardware vault). Compiled only for the bare-metal target. **Unverified**: every file lists the API names that were and were not checked. |
| `partitions.csv` | The partition table: the application, `app_cfg` (the configuration store) and `kek_slot` (the KEK handle). |
| `certs/collector-ca.pem` | The one trust anchor for the telemetry collector, compiled in. **A placeholder**: replace it with your P-384 CA before any use. |
| `tests/` | All unit tests (kept out of production sources), including a RAM NOR flash with power-loss injection. |
| `contracts/` | JSON contracts for the BLE provisioning interface and the telemetry POST. |
| `scripts/validate_contracts.py` | CI consistency checks (contracts, constants, layout, lock file, workflow, docs, traceability, STPA, static import and exhaustive-match checks for Rust). |
| `scripts/pbes2_reference.py`, `scripts/vault_reference.py` | Python twins that check the algorithms of the Rust (PBES2 and its stepper, the vault wiring) against `hashlib`, `hmac` and `cryptography`: how they were verified where no Rust toolchain was available. |
| `scripts/check_enterprise_credentials.py` | **Run before the enterprise upload**: the device's credential rules plus the check it cannot always make (a key without an embedded public point can only be matched to the leaf certificate here). |
| `.github/workflows/build.yml` | CI: contracts, host tests, dependency audit, firmware build with a forbidden-dependency check, artifacts with SHA-384 checksums. Builds on push to `main`, on pull requests and by hand. |
| `docs/` | Architecture, STPA analysis, BLE layer, enterprise Wi-Fi, key protection, build and test, security and compliance, CNSA alignment, traceability, operations, review findings. |

## Platform baseline

| | |
|---|---|
| Rust | stable **1.100.1**, edition 2024, target `riscv32imac-unknown-none-elf` (Tier 2: no `build-std`, no nightly, no `RUSTC_BOOTSTRAP`) |
| HAL, RTOS, radio | `esp-hal` 1.3, `esp-rtos` (Embassy feature), `esp-radio` 1.0.0-rc.0 (a release candidate) |
| Async | `embassy-executor` 0.10, `embassy-net` 0.9, `embassy-time` 0.5; BLE host `trouble-host` 0.7 (it must match `esp-radio`'s `bt-hci` 0.9) |
| BLE, TLS | `trouble-host`; `mbedtls-rs` (Mbed TLS 3.x, C code underneath) |
| Versions | all pinned to what Cargo resolved, three corrected; see [docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md#version-baseline-resolved-2026-12-14). Regenerate `Cargo.lock` after any change ([how](docs/BUILD-AND-TEST.md#cargolock-generated-once)) |

## Quick start

Prerequisites: `rustup` and `espflash`. `rustup` installs the pinned toolchain and the target from
`rust-toolchain.toml`; there is no C toolchain, `cmake` or ESP-IDF to install.

```bash
cargo install espflash --version 4.7.0 --locked   # one-time tool
cargo update                                      # ONCE, with network access: resolves the dependencies, writes Cargo.lock
cargo fw --locked                                 # release build for the ESP32-C6 (alias, see .cargo/config.toml)
cargo fw-flash --locked                           # build, flash with partitions.csv and open the serial monitor
```

Read [docs/BUILD-AND-TEST.md](docs/BUILD-AND-TEST.md#cargolock-generated-once) before the first build: the dependency
set has never been resolved, so the first build is expected to need fixes in `src/fw/*.rs`. For enterprise Wi-Fi the
board also needs the **eFuse HMAC key**
([docs/KEY-PROTECTION.md](docs/KEY-PROTECTION.md#6-building-the-hardware-vault-everything-here-is-unverified)).

Run the unit tests on your workstation (no hardware, no ESP toolchain):

```bash
cargo test --locked --lib --tests
python3 scripts/validate_contracts.py
```

## Provisioning in one minute (first use only)

1. Open the serial console. During pairing the firmware prints `BLE pairing passkey: NNNNNN`; use the latest one.
2. Connect to `ESP32C6-PROV` with a BLE client, negotiate a larger MTU, and pair using that passkey (pairing is not
   bonded).
3. In the **same connection** write UTF-8 strings: SSID, passphrase, optionally the mode (`wpa3` or `wpa2`; default
   `wpa3`), and an `https://` telemetry URL. You may rewrite any of them until you commit; if the connection drops,
   they are discarded. *(Enterprise modes: write the mode first, then `kek-init` to the `enterprise_kek`
   characteristic, then the identity, chain, key and key passphrase in chunks of at most 244 bytes; the handle lives
   only for this connection unless the commit completes.
   [docs/OPERATIONS.md](docs/OPERATIONS.md#enterprise-credentials).)*
4. Read the status: it must say `unprovisioned:ready`.
5. Write `commit` to the commit characteristic. The device validates, seals, stores, reads back and locks (an
   enterprise commit takes seconds); advertising stops.
6. The device joins Wi-Fi and reports to the collector; check the collector.

Five failed pairing sessions in a row suspend advertising for a minute or more (see OPERATIONS).

**Changing anything later requires a personality reset (the factory reset):** hold the **BOOT button for 10 seconds**
while the firmware is running, and release it when the console says so. The indicator on GPIO10 blinks fast while
unprovisioned, slowly when locked. Full procedure and hardware acceptance tests:
[docs/OPERATIONS.md](docs/OPERATIONS.md).

## BLE interface (contract 5.1.0)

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
| Key passphrase (enterprise; used once to decrypt the key, never stored) | `beb5483e-36e1-4688-b7f5-ea07361b26b1` | Write |
| KEK command (`kek-init`; enterprise) | `beb5483e-36e1-4688-b7f5-ea07361b26b2` | Write |
| Telemetry URL | `beb5483e-36e1-4688-b7f5-ea07361b26aa` | Write |
| Commit (`commit`) | `beb5483e-36e1-4688-b7f5-ea07361b26ad` | Write |
| Status | `beb5483e-36e1-4688-b7f5-ea07361b26ab` | Read / Notify |

Status values: `unprovisioned:ready`, `unprovisioned:missing:<fields>`, `unprovisioned:invalid:<reason>`, `fault`,
`disconnected`, `connecting:<ssid>`, `connected:<ipv4>`, `connected`. Rejected writes return ATT errors that say why
(table in [docs/OPERATIONS.md](docs/OPERATIONS.md#status-values-and-att-error-codes-ble-contract-510)).
Limits and rules: [`contracts/ble-provisioning-contract.json`](contracts/ble-provisioning-contract.json); the telemetry
request and the collector TLS policy: [`contracts/http-telemetry-contract.json`](contracts/http-telemetry-contract.json).

## Cargo features

| Feature | Effect |
|---------|--------|
| *(default)* | WPA3 or WPA2 on the ESP32-C6; the enterprise modes need the eFuse HMAC key and a working vault (otherwise they are refused, ATT 156); `https://` telemetry only. This is what CI releases. |
| `insecure-lab` | Also allows open Wi-Fi and `http://` URLs, and lowers the required key-store level to `none` (the vault must still work: there is no software fallback). Lab use only; never published by CI. |

The `tee`, `ble-idf` and `allow-software-key` features of earlier versions no longer exist.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [STAMP / STPA analysis](docs/STPA-ANALYSIS.md)
- [BLE layer: the adapter, the rules, the gates](docs/BLE-LAYER.md)
- [Enterprise Wi-Fi: WPA2/WPA3-Enterprise with P-384 credentials](docs/ENTERPRISE-WIFI.md)
- [Key protection: why the key cannot live in hardware on the ESP32-C6, the eFuse-rooted KEK design, how to build it, the options](docs/KEY-PROTECTION.md)
- [Build and test](docs/BUILD-AND-TEST.md)
- [Security and compliance](docs/SECURITY-AND-COMPLIANCE.md)
- [CNSA alignment and gap register](docs/CNSA-ALIGNMENT.md)
- [Requirements traceability](docs/REQUIREMENTS-TRACEABILITY.md)
- [Operations and hardware acceptance tests](docs/OPERATIONS.md)
- [Review findings and how they were resolved](docs/REVIEW-FINDINGS.md)
- [Changelog](CHANGELOG.md) and [security policy](SECURITY.md)
