//! Host-testable logic for the ESP32-C6 FreeRTOS demo firmware.
//!
//! Everything in this crate is plain Rust with no ESP-IDF dependency, so it is
//! compiled and unit-tested on the build host (see `docs/BUILD-AND-TEST.md`).
//! The ESP-IDF specific wiring lives in the binary (`src/firmware.rs` and the BLE adapters) and
//! is compiled only for `target_os = "espidf"`.
//!
//! Modules:
//! - [`contract`]: constants that mirror the JSON contracts in `contracts/`.
//! - [`config`]: validation and the write-once provisioning lifecycle (personal and enterprise).
//! - [`enterprise`]: validation of the EAP-TLS identity, P-384 certificate chain, encrypted key.
//! - [`pem`], [`der`]: strict PEM / base64 and a minimal DER reader used by [`enterprise`].
//! - [`gatt`]: transport-neutral GATT profile (access rules, ATT errors) used by every BLE adapter.
//! - [`guard`]: pairing lock-out and reconnect back-off timers.
//! - [`status`]: status strings, indicator pattern and Wi-Fi security selection (WPA3 / WPA2).
//! - [`telemetry`]: telemetry payload, URL redaction and posting policy.
//! - [`reset`]: the factory-reset button-hold timer.

#![forbid(unsafe_code)]

pub mod config;
pub mod contract;
pub mod der;
pub mod enterprise;
pub mod gatt;
pub mod guard;
pub mod pem;
pub mod reset;
pub mod status;
pub mod telemetry;
