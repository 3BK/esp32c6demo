//! Shared, synthetic test fixtures.
//!
//! Nothing here is a real credential, host or address: generated strings,
//! RFC 2606 `.test` hosts and RFC 5737 documentation addresses only.
#![allow(dead_code)]

use esp32c6_freertos_demo::config::{ConfigField, Provisioning};
use esp32c6_freertos_demo::gatt::LinkSecurity;

pub mod pki;

/// An encrypted, authenticated link with a 128-bit key (LE Secure Connections).
pub const SECURE: LinkSecurity = LinkSecurity {
    encrypted: true,
    authenticated: true,
    key_size: 16,
};

pub const SSID: &str = "lab-ap";
pub const HTTPS_URL: &str = "https://telemetry.example.test/ingest";

/// Synthetic passphrase of exactly `len` printable ASCII characters.
pub fn passphrase(len: usize) -> String {
    "q".repeat(len)
}

/// Synthetic 64-digit hexadecimal pre-shared key.
pub fn hex_psk() -> String {
    "ab".repeat(32)
}

/// Stage SSID, passphrase and URL (the mode is left at its default).
pub fn stage_all(provisioning: &mut Provisioning) {
    for (field, value) in [
        (ConfigField::Ssid, SSID.to_string()),
        (ConfigField::Password, passphrase(12)),
        (ConfigField::TelemetryUrl, HTTPS_URL.to_string()),
    ] {
        assert!(provisioning.stage(field, value.as_bytes()).is_ok());
    }
}

/// A provisioning state that has been committed and is therefore locked.
pub fn locked() -> Provisioning {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok());
    provisioning
}

/// EAP outer identity used by the enterprise tests.
pub const IDENTITY: &str = "device-0001@example.test";

/// Stage one text value, asserting that it was accepted.
pub fn stage_text(provisioning: &mut Provisioning, field: ConfigField, text: &str) {
    assert!(
        provisioning.stage(field, text.as_bytes()).is_ok(),
        "staging {field:?} failed"
    );
}

/// Split ASCII `text` into pieces of at most `size` bytes, as a BLE client uploads it.
pub fn chunks(text: &str, size: usize) -> Vec<&str> {
    text.as_bytes()
        .chunks(size)
        .map(|piece| core::str::from_utf8(piece).unwrap_or_default())
        .collect()
}

/// Stage everything an enterprise configuration needs in the given mode (`wpa2-enterprise` or
/// `wpa3-enterprise`), uploading the chain and the key in chunks of 200 bytes.
pub fn stage_enterprise(provisioning: &mut Provisioning, mode: &str) {
    stage_text(provisioning, ConfigField::Ssid, SSID);
    stage_text(provisioning, ConfigField::Mode, mode);
    stage_text(provisioning, ConfigField::Identity, IDENTITY);
    for chunk in chunks(&pki::chain_good(), 200) {
        stage_text(provisioning, ConfigField::Chain, chunk);
    }
    for chunk in chunks(&pki::key_good(), 200) {
        stage_text(provisioning, ConfigField::Key, chunk);
    }
    stage_text(provisioning, ConfigField::KeyPassphrase, pki::PASSPHRASE);
    stage_text(provisioning, ConfigField::TelemetryUrl, HTTPS_URL);
}

/// A committed (locked) enterprise configuration.
pub fn locked_enterprise(mode: &str) -> Provisioning {
    let mut provisioning = Provisioning::new();
    stage_enterprise(&mut provisioning, mode);
    assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok());
    provisioning
}
