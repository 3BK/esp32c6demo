//! Host-testable logic for the ESP32-C6 FreeRTOS demo firmware.
//!
//! Everything in this crate is plain Rust with no ESP-IDF dependency, so it is
//! compiled and unit-tested on the build host (see `docs/BUILD-AND-TEST.md`).
//! The ESP-IDF specific wiring lives in the binary (`src/firmware.rs`) and is
//! compiled only for `target_os = "espidf"`.
//!
//! Modules:
//! - [`contract`]: constants that mirror the JSON contracts in `contracts/`.
//! - [`config`]: provisioning configuration model, normalisation, validation.
//! - [`status`]: Wi-Fi status strings and Wi-Fi security selection.
//! - [`telemetry`]: telemetry payload, URL redaction and posting policy.

#![forbid(unsafe_code)]

pub mod config;
pub mod contract;
pub mod status;
pub mod telemetry;
