//! Status strings (BLE status characteristic), local indicator pattern and Wi-Fi security
//! selection.
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::config::{CommitReadiness, ConfigField, Provisioning, ProvisioningState, WifiMode};
use crate::contract::{INDICATOR_FAULT_MS, INDICATOR_LOCKED_MS, INDICATOR_UNPROVISIONED_MS};

/// Wi-Fi part of the status characteristic value.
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

/// REQ-STA-001, REQ-PROV-011: the status characteristic value for the whole device.
///
/// - unprovisioned: `unprovisioned:ready`, `unprovisioned:missing:<ssid,password,url>` or
///   `unprovisioned:invalid:<reason>`, so the operator knows whether a commit will succeed;
/// - faulted: `fault`;
/// - locked: the Wi-Fi status.
#[must_use]
pub fn format_status(provisioning: &Provisioning, connected: bool, ip: Option<&str>) -> String {
    match provisioning.state() {
        ProvisioningState::Faulted => "fault".to_string(),
        ProvisioningState::Locked => {
            let ssid = provisioning
                .config()
                .map_or("", |config| config.ssid.as_str());
            format_wifi_status(connected, ssid, ip)
        }
        ProvisioningState::Unprovisioned => match provisioning.readiness() {
            CommitReadiness::Ready => "unprovisioned:ready".to_string(),
            CommitReadiness::Missing(fields) => {
                let names: Vec<&str> = fields.iter().copied().map(ConfigField::token).collect();
                format!("unprovisioned:missing:{}", names.join(","))
            }
            CommitReadiness::Invalid(error) => format!("unprovisioned:invalid:{}", error.token()),
            CommitReadiness::Closed => "unprovisioned".to_string(),
        },
    }
}

/// REQ-HMI-001: half period of the indicator blink for a state, in milliseconds. A fast blink
/// means the device accepts provisioning, a slow blink means it is locked, a very fast blink means
/// the stored configuration is invalid.
#[must_use]
pub const fn indicator_half_period_ms(state: ProvisioningState) -> u32 {
    match state {
        ProvisioningState::Unprovisioned => INDICATOR_UNPROVISIONED_MS,
        ProvisioningState::Locked => INDICATOR_LOCKED_MS,
        ProvisioningState::Faulted => INDICATOR_FAULT_MS,
    }
}

/// REQ-HMI-001: indicator output level at `now_ms` since boot.
#[must_use]
pub fn indicator_level(state: ProvisioningState, now_ms: u64) -> bool {
    let half = u64::from(indicator_half_period_ms(state));
    (now_ms / half) % 2 == 0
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
    /// WPA2-Enterprise with EAP-TLS (REQ-ENT-004).
    Wpa2Enterprise,
    /// WPA3-Enterprise 192-bit with EAP-TLS: Suite-B ciphers, GCMP-256, BIP-256 and protected
    /// management frames required (REQ-ENT-004).
    Wpa3Enterprise192,
}

impl WifiSecurity {
    /// True for the EAP-TLS modes, which need the enterprise credentials.
    #[must_use]
    pub const fn is_enterprise(self) -> bool {
        matches!(self, Self::Wpa2Enterprise | Self::Wpa3Enterprise192)
    }
}

/// REQ-SEC-002 / REQ-PROV-007: map the committed mode to the Wi-Fi security level.
///
/// The enterprise modes ignore the passphrase (an enterprise configuration has none). Returns
/// `None` when a personal mode has no passphrase and open networks are not permitted, which tells
/// the caller not to start the station at all.
#[must_use]
pub fn select_security(mode: WifiMode, passphrase: &str) -> Option<WifiSecurity> {
    match mode {
        WifiMode::Wpa2Enterprise => return Some(WifiSecurity::Wpa2Enterprise),
        WifiMode::Wpa3Enterprise => return Some(WifiSecurity::Wpa3Enterprise192),
        WifiMode::Wpa3 | WifiMode::Wpa2 => {}
    }
    if passphrase.is_empty() {
        return if cfg!(feature = "insecure-lab") {
            Some(WifiSecurity::Open)
        } else {
            None
        };
    }
    Some(if mode == WifiMode::Wpa2 {
        WifiSecurity::Wpa2Personal
    } else {
        WifiSecurity::Wpa3Personal
    })
}
