//! Constants that mirror the JSON contracts in `contracts/`.
//!
//! `scripts/validate_contracts.py` (run in CI) fails the build if any value in
//! this file drifts from the JSON contracts, and `tests/contract_consistency.rs`
//! performs a second, independent check.

pub const BLE_CONTRACT_VERSION: &str = "3.0.0";
pub const TELEMETRY_CONTRACT_VERSION: &str = "1.3.0";

pub const DEVICE_ID: &str = "esp32c6-devkitc-1-n8";
pub const ADVERTISED_NAME: &str = "ESP32C6-PROV";

pub const NVS_NAMESPACE: &str = "app_cfg";
pub const KEY_WIFI_SSID: &str = "wifi_ssid";
pub const KEY_WIFI_PASS: &str = "wifi_pass";
pub const KEY_WIFI_MODE: &str = "wifi_mode";
pub const KEY_TELEMETRY_URL: &str = "telem_url";
/// Written last; its presence marks a complete, committed (locked) configuration.
pub const KEY_PROV_DONE: &str = "prov_done";
pub const PROV_DONE_VALUE: &str = "1";

pub const PROV_SERVICE_UUID: &str = "4fafc201-1fb5-459e-8fcc-c5c9c331914b";
pub const SSID_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26a8";
pub const PASS_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26a9";
pub const URL_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26aa";
pub const STATUS_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26ab";
pub const MODE_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26ac";
pub const COMMIT_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26ad";

/// Wi-Fi security modes accepted on the mode characteristic. WPA3 is the default.
pub const MODE_WPA3: &str = "wpa3";
pub const MODE_WPA2: &str = "wpa2";

/// The exact payload that commits (and thereby locks) the staged configuration.
pub const COMMIT_COMMAND: &str = "commit";

/// IEEE 802.11 SSIDs are at most 32 octets.
pub const MAX_SSID_BYTES: usize = 32;
/// WPA/WPA2/WPA3 passphrases are 8..=63 printable ASCII characters.
pub const MIN_PASSPHRASE_BYTES: usize = 8;
pub const MAX_PASSPHRASE_BYTES: usize = 63;
/// A 64-character hexadecimal string is accepted as a raw pre-shared key (WPA2 only).
pub const PSK_HEX_BYTES: usize = 64;
/// Longest accepted telemetry URL. Must fit the NVS read buffer (see below).
pub const MAX_URL_BYTES: usize = 255;
/// Largest BLE write payload that is even looked at.
pub const MAX_WRITE_BYTES: usize = 512;

/// NVS `get_str` buffers: longest value plus the terminating NUL.
pub const NVS_SSID_BUF_BYTES: usize = MAX_SSID_BYTES + 1;
pub const NVS_PASS_BUF_BYTES: usize = PSK_HEX_BYTES + 1;
pub const NVS_URL_BUF_BYTES: usize = MAX_URL_BYTES + 1;
pub const NVS_MODE_BUF_BYTES: usize = 8;
pub const NVS_DONE_BUF_BYTES: usize = 4;

/// Factory reset: hold the BOOT button (GPIO9) this long while the firmware is running.
pub const RESET_HOLD_MS: u32 = 10_000;
/// Longest elapsed time credited to the hold timer in one update, so a stalled main
/// loop cannot turn a brief press into a full-length hold.
pub const RESET_HOLD_STEP_MAX_MS: u32 = 1_000;

// --- ATT error codes returned to the BLE client (Bluetooth Core Specification, Vol 3 Part F) ----
// 3 = Write Not Permitted, 5 = Insufficient Authentication, 13 = Invalid Attribute Value Length,
// 14 = Unlikely Error, 15 = Insufficient Encryption. 128..=159 is the application error range.
pub const ATT_WRITE_NOT_PERMITTED: u8 = 3;
pub const ATT_INSUFFICIENT_AUTHENTICATION: u8 = 5;
pub const ATT_INVALID_VALUE_LENGTH: u8 = 13;
pub const ATT_UNLIKELY_ERROR: u8 = 14;
pub const ATT_INSUFFICIENT_ENCRYPTION: u8 = 15;
pub const ATT_APP_NOT_UTF8: u8 = 128;
pub const ATT_APP_SSID_TOO_LONG: u8 = 129;
pub const ATT_APP_CONTROL_CHARACTER: u8 = 130;
pub const ATT_APP_PASSPHRASE_LENGTH: u8 = 131;
pub const ATT_APP_PASSPHRASE_CHARACTERS: u8 = 132;
pub const ATT_APP_WPA3_PASSPHRASE: u8 = 133;
pub const ATT_APP_MODE_INVALID: u8 = 134;
pub const ATT_APP_URL_TOO_LONG: u8 = 135;
pub const ATT_APP_URL_INVALID_CHARACTER: u8 = 136;
pub const ATT_APP_URL_SCHEME: u8 = 137;
pub const ATT_APP_URL_CREDENTIALS: u8 = 138;
pub const ATT_APP_URL_AUTHORITY: u8 = 139;
pub const ATT_APP_INCOMPLETE: u8 = 140;
pub const ATT_APP_BAD_COMMAND: u8 = 141;
pub const ATT_APP_PERSIST_FAILED: u8 = 142;

/// A link is accepted for configuration writes only with a key of at least this many bytes.
pub const MIN_LINK_KEY_BYTES: u8 = 16;

// --- Pairing lock-out (REQ-SEC-010) -------------------------------------------------------------
/// Consecutive failed pairing attempts before advertising is suspended.
pub const MAX_PAIRING_FAILURES: u32 = 5;
/// First lock-out; doubles with every further lock-out until the maximum.
pub const PAIRING_LOCKOUT_BASE_MS: u64 = 60_000;
pub const PAIRING_LOCKOUT_MAX_MS: u64 = 900_000;
/// Only one BLE connection at a time (CONFIG_BT_NIMBLE_MAX_CONNECTIONS).
pub const MAX_BLE_CONNECTIONS: usize = 1;

// --- Wi-Fi reconnect back-off (REQ-REL-001) -----------------------------------------------------
pub const RECONNECT_BASE_MS: u64 = 5_000;
pub const RECONNECT_MAX_MS: u64 = 300_000;

// --- Local indicator and button (REQ-HMI-001, REQ-SEC-014) ----------------------------------------
/// Indicator output. ESP32-C6 strapping pins are GPIO4, GPIO5, GPIO8, GPIO9 and GPIO15 and
/// GPIO4..GPIO7 are the default JTAG pins, so none of them is used for the indicator.
pub const INDICATOR_GPIO: u8 = 10;
/// BOOT button on the DevKitC-1 (strapping pin; pressed = low).
pub const RESET_BUTTON_GPIO: u8 = 9;
/// Sampling period of the local HMI task (button and indicator), independent of the main loop.
pub const HMI_PERIOD_MS: u32 = 100;
/// Half periods of the indicator blink pattern.
pub const INDICATOR_UNPROVISIONED_MS: u32 = 250;
pub const INDICATOR_LOCKED_MS: u32 = 1_000;
pub const INDICATOR_FAULT_MS: u32 = 100;
