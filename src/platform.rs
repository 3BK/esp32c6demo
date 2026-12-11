//! Thin wrappers over ESP-IDF C functions that have no safe wrapper in use here. This module and
//! `ble_idf.rs` are the only places in the project allowed to contain `unsafe` (the hygiene check
//! in `scripts/validate_contracts.py` enforces it, and requires a `SAFETY:` comment on every block).
//!
//! GPIO is driven through the ESP-IDF C API instead of `esp-idf-hal`'s `PinDriver` because the
//! `PinDriver::input` signature differs between `esp-idf-hal` releases (current documentation shows
//! an extra `Pull` argument), and the C functions are stable and callable from any task.
#![allow(unsafe_code)]

use esp_idf_svc::sys;

/// Raw `esp_err_t` returned by an ESP-IDF call that failed.
pub type EspCode = i32;

fn check(code: i32) -> Result<(), EspCode> {
    if code == 0 { Ok(()) } else { Err(code) }
}

/// Hardware random number.
#[must_use]
pub fn random_u32() -> u32 {
    // SAFETY: `esp_random` takes no arguments, has no preconditions and may be called at any time.
    unsafe { sys::esp_random() }
}

/// Six-digit BLE passkey. The modulo bias is negligible for a short-lived, rate-limited code.
#[must_use]
pub fn random_passkey() -> u32 {
    random_u32() % 1_000_000
}

/// Erase the whole NVS partition (configuration, commit marker and anything the BLE or Wi-Fi
/// stacks stored). The caller restarts the device afterwards.
pub fn erase_nvs() -> Result<(), EspCode> {
    // SAFETY: neither function takes a pointer. After this call nothing in the program uses NVS
    // until the restart that follows, so de-initialising it cannot leave a dangling handle in use.
    let (deinit, erase) = unsafe { (sys::nvs_flash_deinit(), sys::nvs_flash_erase()) };
    if deinit != 0 {
        log::warn!("nvs_flash_deinit returned {deinit}; erasing anyway");
    }
    check(erase)
}

/// Restart the chip.
pub fn restart() -> ! {
    // SAFETY: `esp_restart` takes no arguments and does not return.
    unsafe { sys::esp_restart() };
    #[allow(unreachable_code)]
    loop {
        core::hint::spin_loop();
    }
}

/// Configure `pin` as a push-pull output.
pub fn gpio_output(pin: u8) -> Result<(), EspCode> {
    let pin = i32::from(pin);
    // SAFETY: plain integer arguments; ESP-IDF validates the pin number and returns an error code.
    unsafe {
        check(sys::gpio_reset_pin(pin))?;
        check(sys::gpio_set_direction(
            pin,
            sys::gpio_mode_t_GPIO_MODE_OUTPUT,
        ))
    }
}

/// Configure `pin` as an input with the internal pull-up enabled.
pub fn gpio_input_pullup(pin: u8) -> Result<(), EspCode> {
    let pin = i32::from(pin);
    // SAFETY: plain integer arguments; ESP-IDF validates the pin number and returns an error code.
    unsafe {
        check(sys::gpio_reset_pin(pin))?;
        check(sys::gpio_set_direction(
            pin,
            sys::gpio_mode_t_GPIO_MODE_INPUT,
        ))?;
        check(sys::gpio_set_pull_mode(
            pin,
            sys::gpio_pull_mode_t_GPIO_PULLUP_ONLY,
        ))
    }
}

/// Drive an output pin.
pub fn gpio_write(pin: u8, high: bool) {
    // SAFETY: plain integer arguments; an invalid pin only yields an error code, which is ignored
    // because a failed indicator update has no consequence.
    let _ = unsafe { sys::gpio_set_level(i32::from(pin), u32::from(high)) };
}

/// Read a pin level; true means high.
#[must_use]
pub fn gpio_read(pin: u8) -> bool {
    // SAFETY: plain integer argument; no side effects.
    unsafe { sys::gpio_get_level(i32::from(pin)) != 0 }
}
