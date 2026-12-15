//! Firmware entry point.
//!
//! The firmware runs on `esp-hal` and `esp-rtos` with the Embassy executor: no ESP-IDF, no FreeRTOS.
//! Everything that touches hardware is in `src/fw/` and is compiled only for `target_os = "none"`
//! (`riscv32imac-unknown-none-elf`). On any other target this binary is a stub, which lets
//! `cargo test` and `cargo clippy` run on a normal build host.
//!
//! The `unsafe_code` lint is allowed here because the `esp-hal` entry macro and the `esp_app_desc!`
//! macro expand to `unsafe` attributes. The only `unsafe` written in this crate is the C library shim
//! `src/fw/libc_shim.rs` (`memchr` for the Mbed TLS C code); `scripts/validate_contracts.py` checks that.
#![cfg_attr(target_os = "none", no_std)]
#![cfg_attr(target_os = "none", no_main)]
#![allow(unsafe_code)]

#[cfg(target_os = "none")]
extern crate alloc;

#[cfg(target_os = "none")]
mod fw;

// The app descriptor the ESP-IDF second-stage bootloader expects (verified in the esp-hal examples).
#[cfg(target_os = "none")]
esp_bootloader_esp_idf::esp_app_desc!();

#[cfg(target_os = "none")]
#[esp_hal::main]
async fn main(spawner: embassy_executor::Spawner) -> ! {
    fw::run(spawner).await
}

#[cfg(not(target_os = "none"))]
fn main() {
    eprintln!(
        "esp32c6-embassy-demo is firmware: build it with `cargo fw --locked` \
         (see docs/BUILD-AND-TEST.md)."
    );
    std::process::exit(2);
}
