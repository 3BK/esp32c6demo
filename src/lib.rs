//! Host-testable logic for the ESP32-C6 Embassy demo firmware.
//!
//! Everything in this crate is plain `no_std` Rust (it uses `alloc`) with no ESP dependency, so it is
//! compiled and unit-tested on the build host (see `docs/BUILD-AND-TEST.md`). The firmware binary
//! (`src/main.rs` and `src/fw/`, built on `esp-hal`, `esp-rtos` and Embassy) is compiled only for
//! `target_os = "none"`; it calls this crate for every decision and holds only wiring.
//!
//! Modules:
//! - [`contract`]: constants that mirror the JSON contracts in `contracts/`.
//! - [`config`]: validation and the write-once provisioning lifecycle (personal and enterprise), with
//!   the commit split into stages so the executor is never blocked.
//! - [`enterprise`]: validation of the EAP-TLS identity, P-384 certificate chain, encrypted key.
//! - [`secret`]: RAII owners for secrets (scrubbed on drop, never reallocated, redacted `Debug`).
//! - [`keystore`]: key-protection levels and the policy that gates enterprise credentials.
//! - [`txn`]: a write transaction with RAII rollback, so a failed commit leaves nothing behind.
//! - [`partition_table`]: the ESP-IDF partition table (where the two data partitions are).
//! - [`kvstore`]: the two-slot flash configuration store (replaces NVS) over `embedded-storage`.
//! - [`vault`]: the vault trait: KEK lifecycle, the sealed-key record, the stepped decryption.
//! - [`hmac_vault`]: the vault backend: KEK derived by the HMAC peripheral from an eFuse key.
//! - [`pbes2`]: software PBES2 (PBKDF2-HMAC-SHA-384/512, AES-256-CBC), resumable in slices.
//! - [`pem`], [`der`]: strict PEM / base64 and a minimal DER reader used by [`enterprise`].
//! - [`gatt`]: transport-neutral GATT profile (access rules, ATT errors) used by the BLE adapter.
//! - [`guard`]: pairing lock-out and reconnect back-off timers.
//! - [`watchdog`]: task liveness for the supervisor that feeds the hardware watchdog.
//! - [`clock`]: wall clock from SNTP over the monotonic Embassy timer.
//! - [`status`]: status strings, indicator pattern and Wi-Fi security selection (WPA3 / WPA2).
//! - [`telemetry`]: telemetry payload, URL handling and posting policy.
//! - [`reset`]: the factory-reset button-hold timer.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod clock;
pub mod config;
pub mod contract;
pub mod der;
pub mod enterprise;
pub mod gatt;
pub mod guard;
pub mod hmac_vault;
pub mod keystore;
pub mod kvstore;
pub mod partition_table;
pub mod pbes2;
pub mod pem;
pub mod reset;
pub mod secret;
pub mod status;
pub mod telemetry;
pub mod txn;
pub mod vault;
pub mod watchdog;
