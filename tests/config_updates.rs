//! Unit tests: applying untrusted writes to the runtime configuration
//! (REQ-PROV-004, REQ-PROV-005, REQ-PROV-006, REQ-SEC-001).

mod common;

use common::{passphrase, HTTPS_URL, SSID};
use esp32c6_freertos_demo::config::{ConfigError, ConfigField, RuntimeConfig, UpdateOutcome};
use esp32c6_freertos_demo::contract::MAX_WRITE_BYTES;

#[test]
fn req_prov_004_oversized_payload_is_rejected_without_state_change() {
    let mut config = RuntimeConfig::new();
    let before = config.clone();
    let payload = vec![b'a'; MAX_WRITE_BYTES + 1];
    assert_eq!(
        config.apply_update(ConfigField::Ssid, &payload),
        Err(ConfigError::PayloadTooLarge)
    );
    assert_eq!(config, before);
}

#[test]
fn req_prov_004_non_utf8_payload_is_rejected_without_state_change() {
    let mut config = RuntimeConfig::new();
    let before = config.clone();
    assert_eq!(
        config.apply_update(ConfigField::TelemetryUrl, &[0xff, 0xfe, 0xfd]),
        Err(ConfigError::NotUtf8)
    );
    assert_eq!(config, before);
}

#[test]
fn req_prov_004_invalid_values_are_rejected_without_state_change() {
    let mut config = RuntimeConfig::new();
    let before = config.clone();
    let too_long_ssid = "s".repeat(33);
    assert_eq!(
        config.apply_update(ConfigField::Ssid, too_long_ssid.as_bytes()),
        Err(ConfigError::SsidTooLong)
    );
    assert_eq!(
        config.apply_update(ConfigField::Password, b"short"),
        Err(ConfigError::PassphraseLength)
    );
    assert_eq!(
        config.apply_update(ConfigField::TelemetryUrl, b"ftp://telemetry.example.test/"),
        Err(ConfigError::UrlScheme)
    );
    assert_eq!(config, before);
}

#[test]
fn req_prov_005_changed_write_bumps_revision_and_marks_dirty() {
    let mut config = RuntimeConfig::new();
    assert_eq!(config.revision, 1);
    assert!(!config.dirty);

    let outcome = config.apply_update(ConfigField::Ssid, b"  lab-ap\r\n");
    assert_eq!(outcome, Ok(UpdateOutcome::Changed));
    assert_eq!(config.ssid, SSID);
    assert_eq!(config.revision, 2);
    assert!(config.dirty);
}

#[test]
fn req_prov_005_unchanged_write_does_not_bump_revision() {
    let mut config = RuntimeConfig::new();
    assert_eq!(
        config.apply_update(ConfigField::Ssid, SSID.as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    config.dirty = false;
    let revision = config.revision;

    assert_eq!(
        config.apply_update(ConfigField::Ssid, SSID.as_bytes()),
        Ok(UpdateOutcome::Unchanged)
    );
    assert_eq!(config.revision, revision);
    assert!(!config.dirty);
}

#[test]
fn req_prov_005_revision_wraps_without_panic() {
    let mut config = RuntimeConfig::new();
    config.revision = u64::MAX;
    assert_eq!(
        config.apply_update(ConfigField::Ssid, SSID.as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(config.revision, 0);
}

#[test]
fn req_prov_005_ssid_can_be_cleared() {
    let mut config = RuntimeConfig::new();
    assert_eq!(
        config.apply_update(ConfigField::Ssid, SSID.as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(
        config.apply_update(ConfigField::Ssid, b""),
        Ok(UpdateOutcome::Changed)
    );
    assert!(config.ssid.is_empty());
}

#[test]
fn req_prov_006_stored_values_are_loaded_when_valid() {
    let (config, rejected) = RuntimeConfig::from_stored(
        Some(SSID.to_string()),
        Some(passphrase(12)),
        Some(HTTPS_URL.to_string()),
    );
    assert!(rejected.is_empty());
    assert_eq!(config.ssid, SSID);
    assert_eq!(config.password, passphrase(12));
    assert_eq!(config.telemetry_url, HTTPS_URL);
    assert_eq!(config.revision, 1);
    assert!(!config.dirty);
}

#[test]
fn req_prov_006_stored_invalid_values_are_ignored_not_fatal() {
    let (config, rejected) = RuntimeConfig::from_stored(
        Some("s".repeat(40)),
        Some("short".to_string()),
        Some("telemetry-scheme://telemetry.example.test/".to_string()),
    );
    assert_eq!(
        rejected,
        vec![
            ConfigField::Ssid,
            ConfigField::Password,
            ConfigField::TelemetryUrl
        ]
    );
    assert!(config.ssid.is_empty());
    assert!(config.password.is_empty());
    assert!(config.telemetry_url.is_empty());
}

#[test]
fn req_prov_006_missing_or_empty_stored_values_mean_unset() {
    let (config, rejected) = RuntimeConfig::from_stored(None, Some(String::new()), None);
    assert!(rejected.is_empty());
    assert_eq!(config, RuntimeConfig::new());
}

#[test]
fn req_sec_001_debug_output_redacts_secrets() {
    let secret = passphrase(12);
    let mut config = RuntimeConfig::new();
    assert_eq!(
        config.apply_update(ConfigField::Password, secret.as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(
        config.apply_update(
            ConfigField::TelemetryUrl,
            b"https://telemetry.example.test/ingest?token=abc123"
        ),
        Ok(UpdateOutcome::Changed)
    );

    let rendered = format!("{config:?}");
    assert!(!rendered.contains(&secret), "{rendered}");
    assert!(!rendered.contains("abc123"), "{rendered}");
    assert!(rendered.contains("<redacted>"), "{rendered}");
    assert!(rendered.contains("https://telemetry.example.test/..."), "{rendered}");
}
