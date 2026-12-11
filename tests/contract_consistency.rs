//! Unit tests: Rust constants versus the JSON contracts (REQ-CON-001).
//!
//! `scripts/validate_contracts.py` performs the full, parsed comparison in CI;
//! this test is an independent, dependency-free guard that runs with `cargo test`.

use esp32c6_freertos_demo::contract::{
    ADVERTISED_NAME, ATT_APP_BAD_COMMAND, ATT_APP_CONTROL_CHARACTER, ATT_APP_INCOMPLETE,
    ATT_APP_MODE_INVALID, ATT_APP_NOT_UTF8, ATT_APP_PASSPHRASE_CHARACTERS,
    ATT_APP_PASSPHRASE_LENGTH, ATT_APP_PERSIST_FAILED, ATT_APP_SSID_TOO_LONG,
    ATT_APP_URL_AUTHORITY, ATT_APP_URL_CREDENTIALS, ATT_APP_URL_INVALID_CHARACTER,
    ATT_APP_URL_SCHEME, ATT_APP_URL_TOO_LONG, ATT_APP_WPA3_PASSPHRASE,
    ATT_INSUFFICIENT_AUTHENTICATION, ATT_INSUFFICIENT_ENCRYPTION, ATT_INVALID_VALUE_LENGTH,
    ATT_UNLIKELY_ERROR, ATT_WRITE_NOT_PERMITTED, BLE_CONTRACT_VERSION, COMMIT_COMMAND, DEVICE_ID,
    INDICATOR_FAULT_MS, INDICATOR_GPIO, INDICATOR_LOCKED_MS, INDICATOR_UNPROVISIONED_MS,
    KEY_PROV_DONE, KEY_TELEMETRY_URL, KEY_WIFI_MODE, KEY_WIFI_PASS, KEY_WIFI_SSID,
    MAX_BLE_CONNECTIONS, MAX_PAIRING_FAILURES, MAX_PASSPHRASE_BYTES, MAX_SSID_BYTES, MAX_URL_BYTES,
    MAX_WRITE_BYTES, MIN_PASSPHRASE_BYTES, MODE_WPA2, MODE_WPA3, NVS_NAMESPACE,
    PAIRING_LOCKOUT_BASE_MS, PAIRING_LOCKOUT_MAX_MS, PROV_SERVICE_UUID, PSK_HEX_BYTES,
    RESET_BUTTON_GPIO, RESET_HOLD_MS, TELEMETRY_CONTRACT_VERSION,
};
use esp32c6_freertos_demo::gatt::Characteristic;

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
        MODE_WPA3,
        MODE_WPA2,
        COMMIT_COMMAND,
    ] {
        assert!(BLE_CONTRACT.contains(&quoted(value)), "missing {value}");
    }
}

#[test]
fn req_con_001_every_characteristic_of_the_profile_is_in_the_contract() {
    for characteristic in Characteristic::ALL {
        assert!(
            BLE_CONTRACT.contains(&quoted(characteristic.uuid())),
            "missing UUID of {characteristic:?}"
        );
        assert!(
            BLE_CONTRACT.contains(&quoted(characteristic.name())),
            "missing name of {characteristic:?}"
        );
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
fn req_con_001_pairing_policy_matches() {
    assert!(BLE_CONTRACT.contains(&format!("\"maxFailures\": {MAX_PAIRING_FAILURES}")));
    assert!(BLE_CONTRACT.contains(&format!("\"baseMs\": {PAIRING_LOCKOUT_BASE_MS}")));
    assert!(BLE_CONTRACT.contains(&format!("\"maxMs\": {PAIRING_LOCKOUT_MAX_MS}")));
    assert!(BLE_CONTRACT.contains(&format!("\"maxConnections\": {MAX_BLE_CONNECTIONS}")));
    assert!(BLE_CONTRACT.contains("\"bonding\": false"));
}

#[test]
fn req_con_001_indicator_matches() {
    assert!(BLE_CONTRACT.contains(&format!("\"gpio\": {INDICATOR_GPIO}")));
    assert!(BLE_CONTRACT.contains(&format!(
        "\"unprovisionedHalfPeriodMs\": {INDICATOR_UNPROVISIONED_MS}"
    )));
    assert!(BLE_CONTRACT.contains(&format!("\"lockedHalfPeriodMs\": {INDICATOR_LOCKED_MS}")));
    assert!(BLE_CONTRACT.contains(&format!("\"faultHalfPeriodMs\": {INDICATOR_FAULT_MS}")));
}

#[test]
fn req_con_001_att_error_codes_match() {
    let codes: [(&str, u8); 20] = [
        ("writeNotPermitted", ATT_WRITE_NOT_PERMITTED),
        (
            "insufficientAuthentication",
            ATT_INSUFFICIENT_AUTHENTICATION,
        ),
        ("invalidValueLength", ATT_INVALID_VALUE_LENGTH),
        ("unlikelyError", ATT_UNLIKELY_ERROR),
        ("insufficientEncryption", ATT_INSUFFICIENT_ENCRYPTION),
        ("notUtf8", ATT_APP_NOT_UTF8),
        ("ssidTooLong", ATT_APP_SSID_TOO_LONG),
        ("controlCharacter", ATT_APP_CONTROL_CHARACTER),
        ("passphraseLength", ATT_APP_PASSPHRASE_LENGTH),
        ("passphraseCharacters", ATT_APP_PASSPHRASE_CHARACTERS),
        ("wpa3Passphrase", ATT_APP_WPA3_PASSPHRASE),
        ("modeInvalid", ATT_APP_MODE_INVALID),
        ("urlTooLong", ATT_APP_URL_TOO_LONG),
        ("urlInvalidCharacter", ATT_APP_URL_INVALID_CHARACTER),
        ("urlScheme", ATT_APP_URL_SCHEME),
        ("urlCredentials", ATT_APP_URL_CREDENTIALS),
        ("urlAuthority", ATT_APP_URL_AUTHORITY),
        ("incomplete", ATT_APP_INCOMPLETE),
        ("badCommand", ATT_APP_BAD_COMMAND),
        ("persistFailed", ATT_APP_PERSIST_FAILED),
    ];
    for (name, value) in codes {
        assert!(
            BLE_CONTRACT.contains(&format!("\"{name}\": {value}")),
            "ATT error {name} != {value}"
        );
    }
}

#[test]
fn req_con_001_provisioning_is_declared_write_once() {
    assert!(BLE_CONTRACT.contains("\"writeOnce\": true"));
    assert!(BLE_CONTRACT.contains("\"stagedValuesClearedOnConnectionChange\": true"));
}

#[test]
fn req_con_001_telemetry_contract_names_the_device() {
    assert!(TELEMETRY_CONTRACT.contains(&quoted(DEVICE_ID)));
    assert!(TELEMETRY_CONTRACT.contains("\"redirectPolicy\""));
}

#[test]
fn req_hmi_002_indicator_pin_is_not_a_strapping_jtag_usb_or_flash_pin() {
    // ESP32-C6 pins that are read at reset or reserved, as listed by pin guides (strapping: GPIO4,
    // 5, 8, 9, 15; default JTAG: GPIO4 to 7; USB-JTAG: GPIO12 and 13; flash: GPIO24 to 30). Check
    // them against the ESP32-C6 datasheet before changing the indicator pin.
    let reserved = [4u8, 5, 6, 7, 8, 9, 12, 13, 15];
    assert!(!reserved.contains(&INDICATOR_GPIO));
    assert!(!(24..=30).contains(&INDICATOR_GPIO));
    // The BOOT button is deliberately GPIO9: pressed = low, and it is the factory-reset gesture.
    assert_eq!(RESET_BUTTON_GPIO, 9);
    assert_ne!(INDICATOR_GPIO, RESET_BUTTON_GPIO);
}
