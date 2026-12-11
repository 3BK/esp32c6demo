//! Wi-Fi status strings (BLE status characteristic) and security selection.

/// REQ-STA-001: value published on the Wi-Fi status characteristic.
///
/// Allowed values are listed in `contracts/ble-provisioning-contract.json`:
/// `disconnected`, `connecting:<ssid>`, `connected:<ipv4>` and, when the IP
/// address is not yet known, plain `connected`.
#[must_use]
pub fn format_wifi_status(connected: bool, ssid: &str, ip: Option<&str>) -> String {
    if connected {
        match ip {
            Some(addr) if !addr.trim().is_empty() => format!("connected:{}", addr.trim()),
            _ => "connected".to_string(),
        }
    } else if ssid.trim().is_empty() {
        "disconnected".to_string()
    } else {
        format!("connecting:{}", ssid.trim())
    }
}

/// Wi-Fi security level the firmware is willing to join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiSecurity {
    /// Unauthenticated network. Only reachable with the `insecure-lab` feature.
    Open,
    /// WPA2-Personal or stronger (the ESP-IDF threshold accepts WPA2/WPA3).
    Wpa2OrBetter,
}

/// REQ-SEC-002: choose the Wi-Fi security level for a stored passphrase.
///
/// Returns `None` when there is no passphrase and open networks are not
/// permitted, which tells the caller not to start the station at all.
#[must_use]
pub fn select_security(passphrase: &str) -> Option<WifiSecurity> {
    if !passphrase.is_empty() {
        Some(WifiSecurity::Wpa2OrBetter)
    } else if cfg!(feature = "insecure-lab") {
        Some(WifiSecurity::Open)
    } else {
        None
    }
}
