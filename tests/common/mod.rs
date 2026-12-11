//! Shared, synthetic test fixtures.
//!
//! Nothing here is a real credential, host or address: generated strings,
//! RFC 2606 `.test` hosts and RFC 5737 documentation addresses only.
#![allow(dead_code)]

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
