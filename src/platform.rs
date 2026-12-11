//! Thin wrappers over ESP-IDF C functions that have no safe wrapper in use here. This module and
//! `ble_idf.rs` are the only places in the project allowed to contain `unsafe` (the hygiene check
//! in `scripts/validate_contracts.py` enforces it, and requires a `SAFETY:` comment on every block).
//!
//! GPIO is driven through the ESP-IDF C API instead of `esp-idf-hal`'s `PinDriver` because the
//! `PinDriver::input` signature differs between `esp-idf-hal` releases (current documentation shows
//! an extra `Pull` argument), and the C functions are stable and callable from any task.
#![allow(unsafe_code)]

use core::sync::atomic::{AtomicBool, Ordering};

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

// --- WPA2/WPA3-Enterprise (EAP-TLS), REQ-ENT-004 ---------------------------------------------------

/// `ESP_ERR_INVALID_SIZE`, spelled out because the binding constant is not an `esp_err_t`.
const ERR_INVALID_SIZE: EspCode = 0x104;

static ENTERPRISE_CONFIGURED: AtomicBool = AtomicBool::new(false);
static ENTERPRISE_ENABLED: AtomicBool = AtomicBool::new(false);

/// Everything the supplicant needs for EAP-TLS. The texts are copied into buffers that are leaked
/// on purpose: the supplicant stores the pointers, not the data (the ESP-IDF API documents
/// "pointers to the respective data arrays"), and the credentials cannot change before the next
/// factory reset, which restarts the chip.
pub struct EnterpriseSetup<'a> {
    pub identity: &'a str,
    /// The whole chain: the client certificate presented to the RADIUS server.
    pub client_certificate_pem: &'a str,
    /// The issuing CAs: the trust anchors for the RADIUS server's certificate.
    pub ca_pem: &'a str,
    /// The PKCS#8 `ENCRYPTED PRIVATE KEY` PEM.
    pub key_pem: &'a str,
    pub key_passphrase: &'a str,
    /// WPA3-Enterprise 192-bit (Suite-B) certification.
    pub suite_b_192: bool,
}

/// A NUL-terminated copy of `text` that lives for the rest of the program.
fn leak_nul_terminated(text: &str) -> &'static [u8] {
    let mut bytes = Vec::with_capacity(text.len() + 1);
    bytes.extend_from_slice(text.as_bytes());
    bytes.push(0);
    Box::leak(bytes.into_boxed_slice())
}

fn length_i32(length: usize) -> Result<i32, EspCode> {
    i32::try_from(length).map_err(|_| ERR_INVALID_SIZE)
}

/// Hand the EAP-TLS identity, the CA certificates, the client certificate chain, the encrypted
/// private key and its passphrase to the supplicant. Call once, after the station configuration
/// was set and before `esp_wifi_start`; further calls do nothing.
///
/// Length conventions follow the ESP-IDF documentation and `wifi_enterprise` example: the PEM
/// buffers are zero-terminated and their lengths include the terminator; the identity and the key
/// passphrase lengths exclude it. The passphrase convention is not confirmed by the documentation
/// (HAT-21 checks it on hardware).
pub fn enterprise_configure(setup: &EnterpriseSetup<'_>) -> Result<(), EspCode> {
    if ENTERPRISE_CONFIGURED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    let result = enterprise_configure_once(setup);
    if result.is_err() {
        ENTERPRISE_CONFIGURED.store(false, Ordering::Release);
    }
    result
}

fn enterprise_configure_once(setup: &EnterpriseSetup<'_>) -> Result<(), EspCode> {
    let identity = leak_nul_terminated(setup.identity);
    let ca = leak_nul_terminated(setup.ca_pem);
    let certificate = leak_nul_terminated(setup.client_certificate_pem);
    let key = leak_nul_terminated(setup.key_pem);
    let passphrase = leak_nul_terminated(setup.key_passphrase);
    let identity_length = length_i32(identity.len() - 1)?;
    let ca_length = length_i32(ca.len())?;
    let certificate_length = length_i32(certificate.len())?;
    let key_length = length_i32(key.len())?;
    let passphrase_length = length_i32(passphrase.len() - 1)?;
    // SAFETY: every pointer refers to a leaked buffer that lives for the rest of the program and
    // is at least as long as the length passed with it; the lengths were checked to fit an i32.
    // The supplicant only reads from the buffers.
    unsafe {
        check(sys::esp_eap_client_set_identity(identity.as_ptr(), identity_length))?;
        check(sys::esp_eap_client_set_ca_cert(ca.as_ptr(), ca_length))?;
        check(sys::esp_eap_client_set_certificate_and_key(
            certificate.as_ptr(),
            certificate_length,
            key.as_ptr(),
            key_length,
            passphrase.as_ptr(),
            passphrase_length,
        ))?;
        check(sys::esp_eap_client_set_suiteb_192bit_certification(setup.suite_b_192))?;
    }
    Ok(())
}

/// Switch the station to enterprise authentication. Call after [`enterprise_configure`] and
/// before `esp_wifi_start`; further calls do nothing.
pub fn enterprise_enable() -> Result<(), EspCode> {
    if ENTERPRISE_ENABLED.swap(true, Ordering::AcqRel) {
        return Ok(());
    }
    // SAFETY: no arguments; the Wi-Fi driver is initialised by the time the station is started.
    let code = unsafe { sys::esp_wifi_sta_enterprise_enable() };
    if code != 0 {
        ENTERPRISE_ENABLED.store(false, Ordering::Release);
    }
    check(code)
}
