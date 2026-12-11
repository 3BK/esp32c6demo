//! Unit tests: status strings, Wi-Fi security selection, telemetry payload,
//! URL redaction and posting policy
//! (REQ-STA-001, REQ-SEC-001, REQ-SEC-002, REQ-SEC-003, REQ-TEL-001, REQ-TEL-002).

mod common;

use common::{passphrase, HTTPS_URL};
use esp32c6_freertos_demo::config::{ProvisioningState, WifiMode};
use esp32c6_freertos_demo::contract::DEVICE_ID;
use esp32c6_freertos_demo::status::{
    format_device_status, format_wifi_status, select_security, WifiSecurity,
};
use esp32c6_freertos_demo::telemetry::{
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
fn req_sta_001_device_status_reports_the_provisioning_state() {
    assert_eq!(
        format_device_status(ProvisioningState::Unprovisioned, true, "LabAP", Some("192.0.2.42")),
        "unprovisioned"
    );
    assert_eq!(
        format_device_status(ProvisioningState::Faulted, true, "LabAP", Some("192.0.2.42")),
        "fault"
    );
    assert_eq!(
        format_device_status(ProvisioningState::Locked, true, "LabAP", Some("192.0.2.42")),
        "connected:192.0.2.42"
    );
    assert_eq!(
        format_device_status(ProvisioningState::Locked, false, "LabAP", None),
        "connecting:LabAP"
    );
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
    assert!(!should_post_telemetry(true, false, "HTTPS://telemetry.example.test/"));
    // Plain HTTP (lab builds only) has no certificate to validate.
    assert!(should_post_telemetry(true, false, "http://lab.example.test/ingest"));
}
