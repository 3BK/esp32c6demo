//! Unit tests: status strings, indicator pattern, Wi-Fi security selection, telemetry payload,
//! URL redaction and posting policy
//! (REQ-STA-001, REQ-HMI-001, REQ-SEC-001, REQ-SEC-002, REQ-SEC-003, REQ-TEL-001, REQ-TEL-002).

mod common;

use common::{HTTPS_URL, SSID, hex_psk, locked, passphrase, stage_all, stage_text};
use esp32c6_embassy_demo::config::{ConfigField, Provisioning, ProvisioningState, WifiMode};
use esp32c6_embassy_demo::contract::{
    DEVICE_ID, INDICATOR_FAULT_MS, INDICATOR_LOCKED_MS, INDICATOR_UNPROVISIONED_MS,
};
use esp32c6_embassy_demo::status::{
    WifiSecurity, format_status, format_wifi_status, indicator_half_period_ms, indicator_level,
    select_security,
};
use esp32c6_embassy_demo::telemetry::{
    build_telemetry_payload, is_success_status, redact_url, should_post_telemetry,
};

#[test]
fn req_sta_001_wifi_status_strings_match_contract() {
    assert_eq!(format_wifi_status(false, "", None), "disconnected");
    assert_eq!(format_wifi_status(false, "   ", None), "disconnected");
    assert_eq!(format_wifi_status(false, "LabAP", None), "connecting:LabAP");
    assert_eq!(
        format_wifi_status(true, "LabAP", Some("192.0.2.42")),
        "connected:192.0.2.42"
    );
    assert_eq!(format_wifi_status(true, "LabAP", None), "connected");
    assert_eq!(format_wifi_status(true, "LabAP", Some("  ")), "connected");
}

#[test]
fn req_sta_001_unprovisioned_status_reports_what_is_missing() {
    let mut provisioning = Provisioning::new();
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:missing:ssid,password,url"
    );
    assert!(
        provisioning
            .stage(ConfigField::Ssid, SSID.as_bytes())
            .is_ok()
    );
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:missing:password,url"
    );
    stage_all(&mut provisioning);
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:ready"
    );
}

#[test]
fn req_sta_001_unprovisioned_status_reports_inconsistent_values() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert!(
        provisioning
            .stage(ConfigField::Password, hex_psk().as_bytes())
            .is_ok()
    );
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:invalid:wpa3-key"
    );
    assert!(provisioning.stage(ConfigField::Mode, b"wpa2").is_ok());
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:ready"
    );
}

#[test]
fn req_sta_001_locked_and_faulted_status() {
    let provisioning = locked();
    assert_eq!(
        format_status(&provisioning, true, Some("192.0.2.42")),
        "connected:192.0.2.42"
    );
    assert_eq!(
        format_status(&provisioning, false, None),
        "connecting:lab-ap"
    );
    let faulted = Provisioning::from_stored(true, None, None, None, None);
    assert_eq!(format_status(&faulted, true, Some("192.0.2.42")), "fault");
}

#[test]
fn req_sta_001_an_enterprise_mode_reports_its_own_missing_fields() {
    let mut provisioning = common::enterprise_ready();
    stage_text(&mut provisioning, ConfigField::Mode, "wpa3-enterprise");
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:missing:ssid,kek,identity,chain,key,keypass,url"
    );
    stage_text(&mut provisioning, ConfigField::Ssid, SSID);
    stage_text(
        &mut provisioning,
        ConfigField::Identity,
        "device-0001@example.test",
    );
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:missing:kek,chain,key,keypass,url"
    );
}

#[test]
fn req_sta_001_mixed_credentials_are_reported_as_such() {
    // A device that meets the required key-store level: on `Provisioning::new()` (level `none`) the default
    // build refuses the Identity write itself (REQ-KEY-001), before any mix can be detected.
    let mut provisioning = common::enterprise_ready();
    stage_all(&mut provisioning);
    stage_text(
        &mut provisioning,
        ConfigField::Identity,
        "device-0001@example.test",
    );
    assert_eq!(
        format_status(&provisioning, false, None),
        "unprovisioned:invalid:credential-mix"
    );
}

#[test]
fn req_sta_001_a_locked_enterprise_device_reports_wifi_state_only() {
    let (provisioning, _vault) = common::locked_enterprise("wpa2-enterprise");
    assert_eq!(
        format_status(&provisioning, false, None),
        "connecting:lab-ap"
    );
    assert_eq!(
        format_status(&provisioning, true, Some("192.0.2.42")),
        "connected:192.0.2.42"
    );
}

#[test]
fn req_hmi_001_indicator_half_periods_follow_the_state() {
    assert_eq!(
        indicator_half_period_ms(ProvisioningState::Unprovisioned),
        INDICATOR_UNPROVISIONED_MS
    );
    assert_eq!(
        indicator_half_period_ms(ProvisioningState::Locked),
        INDICATOR_LOCKED_MS
    );
    assert_eq!(
        indicator_half_period_ms(ProvisioningState::Faulted),
        INDICATOR_FAULT_MS
    );
    // Faster means more urgent: fault, then unprovisioned, then locked.
    assert!(INDICATOR_FAULT_MS < INDICATOR_UNPROVISIONED_MS);
    assert!(INDICATOR_UNPROVISIONED_MS < INDICATOR_LOCKED_MS);
}

#[test]
fn req_hmi_001_indicator_level_blinks_with_the_half_period() {
    let unprovisioned = ProvisioningState::Unprovisioned;
    assert!(indicator_level(unprovisioned, 0));
    assert!(indicator_level(unprovisioned, 249));
    assert!(!indicator_level(unprovisioned, 250));
    assert!(!indicator_level(unprovisioned, 499));
    assert!(indicator_level(unprovisioned, 500));

    let locked_state = ProvisioningState::Locked;
    assert!(indicator_level(locked_state, 999));
    assert!(!indicator_level(locked_state, 1_000));
    assert!(indicator_level(locked_state, 2_000));

    let faulted = ProvisioningState::Faulted;
    assert!(indicator_level(faulted, 99));
    assert!(!indicator_level(faulted, 100));
    // A very long uptime does not overflow or stall the pattern.
    assert!(indicator_level(faulted, u64::MAX - (u64::MAX % 200)));
}

#[test]
fn req_sec_002_security_selection_follows_the_mode() {
    assert_eq!(
        select_security(WifiMode::Wpa3, &passphrase(12)),
        Some(WifiSecurity::Wpa3Personal)
    );
    assert_eq!(
        select_security(WifiMode::Wpa2, &passphrase(12)),
        Some(WifiSecurity::Wpa2Personal)
    );
}

#[test]
fn req_sec_002_enterprise_modes_select_enterprise_security_without_a_passphrase() {
    assert_eq!(
        select_security(WifiMode::Wpa2Enterprise, ""),
        Some(WifiSecurity::Wpa2Enterprise)
    );
    assert_eq!(
        select_security(WifiMode::Wpa3Enterprise, ""),
        Some(WifiSecurity::Wpa3Enterprise192)
    );
    // A stray passphrase never turns an enterprise mode into a personal one.
    assert_eq!(
        select_security(WifiMode::Wpa3Enterprise, &passphrase(12)),
        Some(WifiSecurity::Wpa3Enterprise192)
    );
    assert!(WifiSecurity::Wpa2Enterprise.is_enterprise());
    assert!(WifiSecurity::Wpa3Enterprise192.is_enterprise());
    assert!(!WifiSecurity::Wpa3Personal.is_enterprise());
    assert!(!WifiSecurity::Wpa2Personal.is_enterprise());
    assert!(!WifiSecurity::Open.is_enterprise());
}

#[test]
fn req_sec_002_open_networks_only_in_lab_builds() {
    for mode in [WifiMode::Wpa3, WifiMode::Wpa2] {
        let open = select_security(mode, "");
        if cfg!(feature = "insecure-lab") {
            assert_eq!(open, Some(WifiSecurity::Open));
        } else {
            assert_eq!(open, None);
        }
    }
}

#[test]
fn req_tel_001_payload_matches_contract() {
    assert_eq!(
        build_telemetry_payload(DEVICE_ID, 7),
        r#"{"device":"esp32c6-devkitc-1-n8","tick":7}"#
    );
    assert_eq!(
        build_telemetry_payload(DEVICE_ID, u32::MAX),
        r#"{"device":"esp32c6-devkitc-1-n8","tick":4294967295}"#
    );
}

#[test]
fn req_tel_001_payload_sanitises_device_identifier() {
    assert_eq!(
        build_telemetry_payload("bad\"id\n", 1),
        r#"{"device":"bad_id_","tick":1}"#
    );
}

#[test]
fn req_tel_002_only_2xx_is_success() {
    for status in [200, 201, 204, 299] {
        assert!(is_success_status(status), "{status}");
    }
    for status in [100, 199, 300, 301, 401, 404, 500, 503] {
        assert!(!is_success_status(status), "{status}");
    }
}

#[test]
fn req_sec_001_redact_url_keeps_only_scheme_and_host() {
    assert_eq!(
        redact_url("https://telemetry.example.test/ingest?token=abc"),
        "https://telemetry.example.test/..."
    );
    assert_eq!(
        redact_url("https://user:pw@telemetry.example.test:8443/x"),
        "https://telemetry.example.test:8443/..."
    );
    assert_eq!(
        redact_url("https://telemetry.example.test"),
        "https://telemetry.example.test"
    );
    assert_eq!(redact_url(""), "");
    assert_eq!(redact_url("not a url"), "<invalid-url>");
}

#[test]
fn req_sec_003_posting_policy() {
    // Needs a connection and a configured URL.
    assert!(!should_post_telemetry(false, true, HTTPS_URL));
    assert!(!should_post_telemetry(true, true, ""));
    assert!(!should_post_telemetry(true, true, "   "));
    // TLS endpoints wait for time synchronisation.
    assert!(!should_post_telemetry(true, false, HTTPS_URL));
    assert!(should_post_telemetry(true, true, HTTPS_URL));
    assert!(!should_post_telemetry(
        true,
        false,
        "HTTPS://telemetry.example.test/"
    ));
    // Plain HTTP (lab builds only) has no certificate to validate.
    assert!(should_post_telemetry(
        true,
        false,
        "http://lab.example.test/ingest"
    ));
}
