//! Firmware entry point.
//!
//! All ESP-IDF specific code lives in `firmware.rs` and is compiled only for
//! the ESP-IDF target. On any other target this binary is a stub, which lets
//! `cargo test` and `cargo clippy` run on a normal build host without an
//! ESP-IDF toolchain.

#[cfg(target_os = "espidf")]
mod firmware;

#[cfg(target_os = "espidf")]
fn main() -> anyhow::Result<()> {
    firmware::run()
}

#[cfg(not(target_os = "espidf"))]
fn main() {
    eprintln!(
        "esp32c6-freertos-demo is firmware: build it with \
         `cargo build --release --target riscv32imac-esp-espidf` (see docs/BUILD-AND-TEST.md)."
    );
    std::process::exit(2);
}
