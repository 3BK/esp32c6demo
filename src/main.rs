//! Firmware entry point.
//!
//! All ESP-IDF specific code is compiled only for the ESP-IDF target. On any other target this
//! binary is a stub, which lets `cargo test` and `cargo clippy` run on a normal build host without
//! an ESP-IDF toolchain.
//!
//! BLE adapters (exactly one is compiled in; see `docs/BLE-LAYER.md`):
//! - default: `ble_wrapper.rs`, built on the `esp32-nimble` crate;
//! - feature `ble-idf`: `ble_idf.rs`, built directly on the ESP-IDF NimBLE host.

#[cfg(target_os = "espidf")]
mod ble_common;
#[cfg(all(target_os = "espidf", feature = "ble-idf"))]
mod ble_idf;
#[cfg(all(target_os = "espidf", not(feature = "ble-idf")))]
mod ble_wrapper;
#[cfg(target_os = "espidf")]
mod firmware;
#[cfg(target_os = "espidf")]
mod platform;
#[cfg(target_os = "espidf")]
mod storage;

#[cfg(target_os = "espidf")]
fn main() -> anyhow::Result<()> {
    firmware::run()
}

#[cfg(not(target_os = "espidf"))]
fn main() {
    eprintln!(
        "esp32c6-freertos-demo is firmware: build it with `cargo fw --locked` \
         (see docs/BUILD-AND-TEST.md)."
    );
    std::process::exit(2);
}
