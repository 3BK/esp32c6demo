//! Shared, synthetic test fixtures.
//!
//! Nothing here is a real credential, host or address: generated strings,
//! RFC 2606 `.test` hosts and RFC 5737 documentation addresses only.
#![allow(dead_code)]

use esp32c6_embassy_demo::config::{CommitError, ConfigField, Provisioning};
use esp32c6_embassy_demo::gatt::LinkSecurity;
use esp32c6_embassy_demo::keystore::required_key_protection;

pub mod flash;
pub mod pki;
pub mod vault;

use vault::FakeVault;

/// Hexadecimal text to bytes (the fixtures keep DER and points as hex).
pub fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digits = core::str::from_utf8(pair).unwrap_or("00");
            u8::from_str_radix(digits, 16).unwrap_or(0)
        })
        .collect()
}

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

/// A first-use state on a device whose key store meets what this build requires, so enterprise
/// credentials are accepted whatever Cargo feature the tests run under (REQ-KEY-001). No KEK yet:
/// call [`with_kek`] (the `kek-init` of a real client).
pub fn enterprise_ready() -> Provisioning {
    Provisioning::with_key_protection(required_key_protection())
}

/// `kek-init`: the vault draws a KEK and the state notes it.
pub fn with_kek(provisioning: &mut Provisioning, vault: &mut FakeVault) {
    assert!(
        provisioning.init_kek(vault).is_ok(),
        "kek-init was refused"
    );
}

/// An enterprise state that has its KEK and everything staged, ready to commit.
pub fn enterprise_staged(mode: &str) -> (Provisioning, FakeVault) {
    let mut provisioning = enterprise_ready();
    let mut vault = FakeVault::new();
    with_kek(&mut provisioning, &mut vault);
    stage_enterprise(&mut provisioning, mode);
    (provisioning, vault)
}

/// Commit through the vault with a persist step that always succeeds.
pub fn commit_enterprise(
    provisioning: &mut Provisioning,
    vault: &mut FakeVault,
) -> Result<(), CommitError<()>> {
    provisioning.commit_with_vault(vault, |_| Ok::<(), ()>(()))
}

/// A committed (locked) enterprise configuration, and the vault that holds its KEK.
pub fn locked_enterprise(mode: &str) -> (Provisioning, FakeVault) {
    let (mut provisioning, mut vault) = enterprise_staged(mode);
    assert!(
        commit_enterprise(&mut provisioning, &mut vault).is_ok(),
        "the enterprise commit must succeed"
    );
    (provisioning, vault)
}

/// The sealed record of a committed enterprise configuration.
pub fn sealed_record(provisioning: &Provisioning) -> Vec<u8> {
    provisioning
        .config()
        .and_then(|config| config.enterprise.as_ref())
        .map(|enterprise| enterprise.sealed_key.clone())
        .unwrap_or_default()
}

/// Like [`stage_enterprise`], but writes that the device refuses are ignored. Used to show that a
/// device which cannot protect the key never ends up with a committable enterprise configuration.
pub fn stage_enterprise_best_effort(provisioning: &mut Provisioning, mode: &str) {
    let _ = provisioning.stage(ConfigField::Ssid, SSID.as_bytes());
    let _ = provisioning.stage(ConfigField::Mode, mode.as_bytes());
    let _ = provisioning.stage(ConfigField::Identity, IDENTITY.as_bytes());
    for chunk in chunks(&pki::chain_good(), 200) {
        let _ = provisioning.stage(ConfigField::Chain, chunk.as_bytes());
    }
    for chunk in chunks(&pki::key_good(), 200) {
        let _ = provisioning.stage(ConfigField::Key, chunk.as_bytes());
    }
    let _ = provisioning.stage(ConfigField::KeyPassphrase, pki::PASSPHRASE.as_bytes());
    let _ = provisioning.stage(ConfigField::TelemetryUrl, HTTPS_URL.as_bytes());
}
