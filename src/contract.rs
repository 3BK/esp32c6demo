//! Constants that mirror the JSON contracts in `contracts/`.
//!
//! `scripts/validate_contracts.py` (run in CI) fails the build if any value in
//! this file drifts from the JSON contracts, and `tests/contract_consistency.rs`
//! performs a second, independent check.

pub const BLE_CONTRACT_VERSION: &str = "4.0.0";
pub const TELEMETRY_CONTRACT_VERSION: &str = "1.3.0";

pub const DEVICE_ID: &str = "esp32c6-devkitc-1-n8";
pub const ADVERTISED_NAME: &str = "ESP32C6-PROV";

pub const NVS_NAMESPACE: &str = "app_cfg";
pub const KEY_WIFI_SSID: &str = "wifi_ssid";
pub const KEY_WIFI_PASS: &str = "wifi_pass";
pub const KEY_WIFI_MODE: &str = "wifi_mode";
pub const KEY_TELEMETRY_URL: &str = "telem_url";
/// Enterprise (EAP-TLS) credentials. NVS keys are limited to 15 characters.
pub const KEY_WIFI_IDENTITY: &str = "wifi_ident";
pub const KEY_ENT_CHAIN: &str = "ent_chain";
pub const KEY_ENT_KEY: &str = "ent_key";
pub const KEY_ENT_KEY_PASS: &str = "ent_kpass";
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
pub const IDENTITY_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26ae";
pub const CHAIN_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26af";
pub const KEY_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26b0";
pub const KEY_PASS_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26b1";

/// Wi-Fi security modes accepted on the mode characteristic. WPA3 (personal) is the default.
pub const MODE_WPA3: &str = "wpa3";
pub const MODE_WPA2: &str = "wpa2";
/// WPA2-Enterprise (EAP-TLS).
pub const MODE_WPA2_ENTERPRISE: &str = "wpa2-enterprise";
/// WPA3-Enterprise 192-bit (Suite-B / CNSA-style: GCMP-256, BIP-256, PMF required, EAP-TLS).
pub const MODE_WPA3_ENTERPRISE: &str = "wpa3-enterprise";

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

// --- Enterprise credentials (REQ-PROV-013, REQ-PROV-014, REQ-ENT-001 to REQ-ENT-004) ---------------
/// EAP outer identity (an NAI such as `device-0001@example.test`).
pub const MAX_IDENTITY_BYTES: usize = 64;
/// Longest accepted PEM certificate chain (about five P-384 certificates).
pub const MAX_ENT_CHAIN_BYTES: usize = 6144;
/// Longest accepted encrypted private key. ESP-IDF itself limits the key to 4096 bytes.
pub const MAX_ENT_KEY_BYTES: usize = 2048;
/// Most certificates in the chain (the leaf plus its issuing CAs).
pub const MAX_ENT_CERTIFICATES: usize = 6;
/// Fewest certificates: the leaf plus at least one issuer that acts as the trust anchor.
pub const MIN_ENT_CERTIFICATES: usize = 2;
/// Passphrase protecting the PKCS#8 private key.
pub const MIN_KEY_PASSPHRASE_BYTES: usize = 8;
pub const MAX_KEY_PASSPHRASE_BYTES: usize = 128;
/// PBKDF2 iteration count below which the key protection is rejected (RFC 8018 minimum).
pub const MIN_PBKDF2_ITERATIONS: u32 = 1_000;
/// NVS `get_str` buffers: longest value plus the terminating NUL.
pub const NVS_SSID_BUF_BYTES: usize = MAX_SSID_BYTES + 1;
pub const NVS_PASS_BUF_BYTES: usize = PSK_HEX_BYTES + 1;
pub const NVS_URL_BUF_BYTES: usize = MAX_URL_BYTES + 1;
pub const NVS_MODE_BUF_BYTES: usize = 16;
pub const NVS_IDENTITY_BUF_BYTES: usize = MAX_IDENTITY_BYTES + 1;
pub const NVS_CHAIN_BUF_BYTES: usize = MAX_ENT_CHAIN_BYTES;
pub const NVS_KEY_BUF_BYTES: usize = MAX_ENT_KEY_BYTES;
pub const NVS_KEY_PASS_BUF_BYTES: usize = MAX_KEY_PASSPHRASE_BYTES + 1;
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
pub const ATT_APP_IDENTITY_INVALID: u8 = 143;
pub const ATT_APP_PEM_FORMAT: u8 = 144;
pub const ATT_APP_CHAIN_TOO_LARGE: u8 = 145;
pub const ATT_APP_KEY_TOO_LARGE: u8 = 146;
pub const ATT_APP_CHAIN_TOO_SHORT: u8 = 147;
pub const ATT_APP_CHAIN_INVALID: u8 = 148;
pub const ATT_APP_CHAIN_ORDER: u8 = 149;
pub const ATT_APP_CERT_NOT_P384: u8 = 150;
pub const ATT_APP_CERT_SIGNATURE: u8 = 151;
pub const ATT_APP_KEY_INVALID: u8 = 152;
pub const ATT_APP_KEY_PROTECTION: u8 = 153;
pub const ATT_APP_KEY_PASSPHRASE: u8 = 154;
pub const ATT_APP_CREDENTIAL_MIX: u8 = 155;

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
