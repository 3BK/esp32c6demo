//! Unit tests: Rust constants versus the JSON contracts (REQ-CON-001).
//!
//! `scripts/validate_contracts.py` performs the full, parsed comparison in CI;
//! this test is an independent, dependency-free guard that runs with `cargo test`.

use esp32c6_freertos_demo::contract::{
    ADVERTISED_NAME, BLE_CONTRACT_VERSION, COMMIT_CHAR_UUID, COMMIT_COMMAND, DEVICE_ID,
    KEY_PROV_DONE, KEY_TELEMETRY_URL, KEY_WIFI_MODE, KEY_WIFI_PASS, KEY_WIFI_SSID,
    MAX_PASSPHRASE_BYTES, MAX_SSID_BYTES, MAX_URL_BYTES, MAX_WRITE_BYTES, MIN_PASSPHRASE_BYTES,
    MODE_CHAR_UUID, MODE_WPA2, MODE_WPA3, NVS_NAMESPACE, PASS_CHAR_UUID, PROV_SERVICE_UUID,
    PSK_HEX_BYTES, RESET_HOLD_MS, SSID_CHAR_UUID, STATUS_CHAR_UUID, TELEMETRY_CONTRACT_VERSION,
    URL_CHAR_UUID,
};

const BLE_CONTRACT: &str = include_str!("../contracts/ble-provisioning-contract.json");
const TELEMETRY_CONTRACT: &str = include_str!("../contracts/http-telemetry-contract.json");

fn quoted(value: &str) -> String {
    format!("\"{value}\"")
}

#[test]
fn req_con_001_ble_contract_lists_every_identifier() {
    for value in [
        ADVERTISED_NAME,
        DEVICE_ID,
        NVS_NAMESPACE,
        KEY_WIFI_SSID,
        KEY_WIFI_PASS,
        KEY_WIFI_MODE,
        KEY_TELEMETRY_URL,
        KEY_PROV_DONE,
        PROV_SERVICE_UUID,
        SSID_CHAR_UUID,
        PASS_CHAR_UUID,
        URL_CHAR_UUID,
        STATUS_CHAR_UUID,
        MODE_CHAR_UUID,
        COMMIT_CHAR_UUID,
        MODE_WPA3,
        MODE_WPA2,
        COMMIT_COMMAND,
    ] {
        assert!(BLE_CONTRACT.contains(&quoted(value)), "missing {value}");
    }
}

#[test]
fn req_con_001_contract_versions_match() {
    assert!(BLE_CONTRACT.contains(&format!("\"contractVersion\": \"{BLE_CONTRACT_VERSION}\"")));
    assert!(TELEMETRY_CONTRACT.contains(&format!(
        "\"contractVersion\": \"{TELEMETRY_CONTRACT_VERSION}\""
    )));
}

#[test]
fn req_con_001_limits_match() {
    let limits: [(&str, usize); 6] = [
        ("ssidMaxBytes", MAX_SSID_BYTES),
        ("passphraseMinBytes", MIN_PASSPHRASE_BYTES),
        ("passphraseMaxBytes", MAX_PASSPHRASE_BYTES),
        ("passphraseHexBytes", PSK_HEX_BYTES),
        ("telemetryUrlMaxBytes", MAX_URL_BYTES),
        ("writeMaxBytes", MAX_WRITE_BYTES),
    ];
    for (name, value) in limits {
        assert!(
            BLE_CONTRACT.contains(&format!("\"{name}\": {value}")),
            "limit {name} != {value}"
        );
    }
    assert!(BLE_CONTRACT.contains(&format!("\"factoryResetHoldMs\": {RESET_HOLD_MS}")));
}

#[test]
fn req_con_001_provisioning_is_declared_write_once() {
    assert!(BLE_CONTRACT.contains("\"writeOnce\": true"));
}

#[test]
fn req_con_001_telemetry_contract_names_the_device() {
    assert!(TELEMETRY_CONTRACT.contains(&quoted(DEVICE_ID)));
}
