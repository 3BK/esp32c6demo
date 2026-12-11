//! Status strings (BLE status characteristic) and Wi-Fi security selection.

use crate::config::{ProvisioningState, WifiMode};

/// REQ-STA-001: Wi-Fi part of the status characteristic value.
///
/// `disconnected`, `connecting:<ssid>`, `connected:<ipv4>` and, when the IP address is not
/// yet known, plain `connected`.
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

/// REQ-STA-001: full status value. `unprovisioned` means the device is waiting for first-use
/// provisioning; `fault` means the stored configuration is invalid (factory reset required).
#[must_use]
pub fn format_device_status(
    state: ProvisioningState,
    connected: bool,
    ssid: &str,
    ip: Option<&str>,
) -> String {
    match state {
        ProvisioningState::Unprovisioned => "unprovisioned".to_string(),
        ProvisioningState::Faulted => "fault".to_string(),
        ProvisioningState::Locked => format_wifi_status(connected, ssid, ip),
    }
}

/// Wi-Fi security level the firmware is willing to join. It is the *minimum* accepted:
/// the access point must offer at least this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WifiSecurity {
    /// Unauthenticated network. Only reachable with the `insecure-lab` feature.
    Open,
    /// WPA2-Personal (CCMP). Chosen explicitly at provisioning.
    Wpa2Personal,
    /// WPA3-Personal (SAE with protected management frames). The default.
    Wpa3Personal,
}

/// REQ-SEC-002 / REQ-PROV-007: map the committed mode to the Wi-Fi security level.
///
/// Returns `None` when there is no passphrase and open networks are not permitted, which tells
/// the caller not to start the station at all.
#[must_use]
pub fn select_security(mode: WifiMode, passphrase: &str) -> Option<WifiSecurity> {
    if passphrase.is_empty() {
        return if cfg!(feature = "insecure-lab") {
            Some(WifiSecurity::Open)
        } else {
            None
        };
    }
    Some(match mode {
        WifiMode::Wpa3 => WifiSecurity::Wpa3Personal,
        WifiMode::Wpa2 => WifiSecurity::Wpa2Personal,
    })
}
