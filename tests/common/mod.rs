//! Shared, synthetic test fixtures.
//!
//! Nothing here is a real credential, host or address: generated strings,
//! RFC 2606 `.test` hosts and RFC 5737 documentation addresses only.
#![allow(dead_code)]

use esp32c6_freertos_demo::config::{ConfigField, Provisioning};
use esp32c6_freertos_demo::gatt::LinkSecurity;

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
