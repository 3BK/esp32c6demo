//! Constants that mirror the JSON contracts in `contracts/`.
//!
//! `scripts/validate_contracts.py` (run in CI) fails the build if any value in
//! this file drifts from the JSON contracts, and `tests/contract_consistency.rs`
//! performs a second, independent check.

pub const BLE_CONTRACT_VERSION: &str = "1.1.0";
pub const TELEMETRY_CONTRACT_VERSION: &str = "1.1.0";

pub const DEVICE_ID: &str = "esp32c6-devkitc-1-n8";
pub const ADVERTISED_NAME: &str = "ESP32C6-PROV";

pub const NVS_NAMESPACE: &str = "app_cfg";
pub const KEY_WIFI_SSID: &str = "wifi_ssid";
pub const KEY_WIFI_PASS: &str = "wifi_pass";
pub const KEY_TELEMETRY_URL: &str = "telem_url";

pub const PROV_SERVICE_UUID: &str = "4fafc201-1fb5-459e-8fcc-c5c9c331914b";
pub const SSID_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26a8";
pub const PASS_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26a9";
pub const URL_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26aa";
pub const STATUS_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26ab";

/// IEEE 802.11 SSIDs are at most 32 octets.
pub const MAX_SSID_BYTES: usize = 32;
/// WPA/WPA2 passphrases are 8..=63 printable ASCII characters.
pub const MIN_PASSPHRASE_BYTES: usize = 8;
pub const MAX_PASSPHRASE_BYTES: usize = 63;
/// A 64-character hexadecimal string is accepted as a raw pre-shared key.
pub const PSK_HEX_BYTES: usize = 64;
/// Longest accepted telemetry URL. Must fit the NVS read buffer (see below).
pub const MAX_URL_BYTES: usize = 255;
/// Largest BLE write payload that is even looked at.
pub const MAX_WRITE_BYTES: usize = 512;

/// NVS `get_str` buffers: longest value plus the terminating NUL.
pub const NVS_SSID_BUF_BYTES: usize = MAX_SSID_BYTES + 1;
pub const NVS_PASS_BUF_BYTES: usize = PSK_HEX_BYTES + 1;
pub const NVS_URL_BUF_BYTES: usize = MAX_URL_BYTES + 1;
