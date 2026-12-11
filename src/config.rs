//! Provisioning configuration model, normalisation and validation.
//!
//! All data that arrives over BLE (or is read back from NVS) is untrusted. It
//! is normalised and validated here, on the host-testable side, before it can
//! reach the Wi-Fi stack, the HTTP client or flash.

use core::fmt;

use crate::contract::{
    MAX_PASSPHRASE_BYTES, MAX_SSID_BYTES, MAX_URL_BYTES, MAX_WRITE_BYTES, MIN_PASSPHRASE_BYTES,
    PSK_HEX_BYTES,
};
use crate::telemetry::redact_url;

/// The three provisionable settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigField {
    Ssid,
    Password,
    TelemetryUrl,
}

impl ConfigField {
    /// Human-readable label that is safe to log (never contains a value).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ssid => "Wi-Fi SSID",
            Self::Password => "Wi-Fi passphrase",
            Self::TelemetryUrl => "telemetry URL",
        }
    }
}

/// Why a provisioning write was rejected. Messages never contain the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError {
    PayloadTooLarge,
    NotUtf8,
    SsidTooLong,
    ControlCharacter,
    PassphraseLength,
    PassphraseCharacters,
    UrlTooLong,
    UrlInvalidCharacter,
    UrlScheme,
    UrlCredentials,
    UrlAuthority,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::PayloadTooLarge => "payload too large",
            Self::NotUtf8 => "payload is not valid UTF-8",
            Self::SsidTooLong => "SSID longer than 32 bytes",
            Self::ControlCharacter => "value contains a control character",
            Self::PassphraseLength => "passphrase must be 8-63 characters (or 64 hex digits)",
            Self::PassphraseCharacters => "passphrase contains unsupported characters",
            Self::UrlTooLong => "URL too long",
            Self::UrlInvalidCharacter => "URL must be printable ASCII without spaces",
            Self::UrlScheme => "URL scheme not permitted (https is required)",
            Self::UrlCredentials => "URL must not embed credentials",
            Self::UrlAuthority => "URL host or port is malformed",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ConfigError {}

/// Result of applying a write to the in-memory configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    Changed,
    Unchanged,
}

// --- Normalisation -----------------------------------------------------------

/// SSIDs: surrounding whitespace is trimmed.
#[must_use]
pub fn normalize_ssid(raw: &str) -> String {
    raw.trim().to_string()
}

/// Passphrases: only trailing CR/LF are removed; spaces are significant.
#[must_use]
pub fn normalize_password(raw: &str) -> String {
    raw.trim_end_matches(['\r', '\n']).to_string()
}

/// URLs: surrounding whitespace is trimmed.
#[must_use]
pub fn normalize_telemetry_url(raw: &str) -> String {
    raw.trim().to_string()
}

// --- Validation --------------------------------------------------------------

/// REQ-PROV-001: at most 32 bytes, no control characters. Empty means "unset".
///
/// # Errors
/// Returns [`ConfigError::SsidTooLong`] or [`ConfigError::ControlCharacter`].
pub fn validate_ssid(ssid: &str) -> Result<(), ConfigError> {
    if ssid.len() > MAX_SSID_BYTES {
        return Err(ConfigError::SsidTooLong);
    }
    if ssid.chars().any(char::is_control) {
        return Err(ConfigError::ControlCharacter);
    }
    Ok(())
}

/// REQ-PROV-002: 8-63 printable ASCII characters, or exactly 64 hex digits.
/// An empty passphrase (open network) is accepted only with `insecure-lab`.
///
/// # Errors
/// Returns [`ConfigError::PassphraseLength`] or [`ConfigError::PassphraseCharacters`].
pub fn validate_passphrase(passphrase: &str) -> Result<(), ConfigError> {
    if passphrase.is_empty() {
        return if cfg!(feature = "insecure-lab") {
            Ok(())
        } else {
            Err(ConfigError::PassphraseLength)
        };
    }
    let len = passphrase.len();
    if len == PSK_HEX_BYTES {
        return if passphrase.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(())
        } else {
            Err(ConfigError::PassphraseCharacters)
        };
    }
    if !(MIN_PASSPHRASE_BYTES..=MAX_PASSPHRASE_BYTES).contains(&len) {
        return Err(ConfigError::PassphraseLength);
    }
    if passphrase.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Ok(())
    } else {
        Err(ConfigError::PassphraseCharacters)
    }
}

/// REQ-PROV-003: empty (telemetry disabled) or an `https://` URL of at most
/// 255 printable-ASCII bytes with a well-formed host/port and no embedded
/// credentials. Plain-HTTP URLs are accepted only with `insecure-lab`.
///
/// # Errors
/// Returns the first [`ConfigError`] variant that applies.
pub fn validate_telemetry_url(url: &str) -> Result<(), ConfigError> {
    if url.is_empty() {
        return Ok(());
    }
    if url.len() > MAX_URL_BYTES {
        return Err(ConfigError::UrlTooLong);
    }
    if !url.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ConfigError::UrlInvalidCharacter);
    }
    let (scheme, rest) = url.split_once("://").ok_or(ConfigError::UrlScheme)?;
    let scheme_allowed = scheme.eq_ignore_ascii_case("https")
        || (cfg!(feature = "insecure-lab") && scheme.eq_ignore_ascii_case("http"));
    if !scheme_allowed {
        return Err(ConfigError::UrlScheme);
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.contains('@') {
        return Err(ConfigError::UrlCredentials);
    }
    validate_authority(authority)
}

fn validate_authority(authority: &str) -> Result<(), ConfigError> {
    let (host, port, bracketed) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, tail) = inner.split_once(']').ok_or(ConfigError::UrlAuthority)?;
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':').ok_or(ConfigError::UrlAuthority)?)
        };
        (host, port, true)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, Some(port), false)
    } else {
        (authority, None, false)
    };
    if host.is_empty() || (!bracketed && host.contains(':')) {
        return Err(ConfigError::UrlAuthority);
    }
    match port {
        Some(p) if !is_valid_port(p) => Err(ConfigError::UrlAuthority),
        _ => Ok(()),
    }
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|n| n != 0)
}

fn normalize(field: ConfigField, raw: &str) -> String {
    match field {
        ConfigField::Ssid => normalize_ssid(raw),
        ConfigField::Password => normalize_password(raw),
        ConfigField::TelemetryUrl => normalize_telemetry_url(raw),
    }
}

fn validate(field: ConfigField, value: &str) -> Result<(), ConfigError> {
    match field {
        ConfigField::Ssid => validate_ssid(value),
        ConfigField::Password => validate_passphrase(value),
        ConfigField::TelemetryUrl => validate_telemetry_url(value),
    }
}

// --- Runtime configuration ---------------------------------------------------

/// In-memory copy of the provisioned settings plus change tracking.
///
/// `Debug` is implemented by hand so the passphrase can never reach a log, and
/// the telemetry URL is reduced to scheme and host (REQ-SEC-001).
#[derive(Clone, PartialEq, Eq)]
pub struct RuntimeConfig {
    pub ssid: String,
    pub password: String,
    pub telemetry_url: String,
    /// Incremented on every accepted change; used to detect work to apply.
    pub revision: u64,
    /// True when the in-memory value has not yet been written to NVS.
    pub dirty: bool,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for RuntimeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeConfig")
            .field("ssid", &self.ssid)
            .field("password", &"<redacted>")
            .field("telemetry_url", &redact_url(&self.telemetry_url))
            .field("revision", &self.revision)
            .field("dirty", &self.dirty)
            .finish()
    }
}

impl RuntimeConfig {
    /// Unprovisioned state: nothing configured, revision 1, nothing to persist.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ssid: String::new(),
            password: String::new(),
            telemetry_url: String::new(),
            revision: 1,
            dirty: false,
        }
    }

    /// REQ-PROV-006: build the initial state from values read back from NVS.
    ///
    /// Values that fail validation (corrupt flash, older firmware, tampering)
    /// are ignored and reported in the returned list instead of aborting
    /// start-up. An empty stored value simply means "not set".
    #[must_use]
    pub fn from_stored(
        ssid: Option<String>,
        password: Option<String>,
        telemetry_url: Option<String>,
    ) -> (Self, Vec<ConfigField>) {
        let mut config = Self::new();
        let mut rejected = Vec::new();
        let stored = [
            (ConfigField::Ssid, ssid),
            (ConfigField::Password, password),
            (ConfigField::TelemetryUrl, telemetry_url),
        ];
        for (field, raw) in stored {
            let Some(raw) = raw else { continue };
            let value = normalize(field, &raw);
            if !value.is_empty() && validate(field, &value).is_err() {
                rejected.push(field);
                continue;
            }
            *config.slot_mut(field) = value;
        }
        (config, rejected)
    }

    /// REQ-PROV-004/005: apply one untrusted BLE write.
    ///
    /// On any error the configuration is left untouched. A write that does not
    /// change the stored value does not bump the revision, so repeated
    /// identical writes cannot force a Wi-Fi restart.
    ///
    /// # Errors
    /// Returns the [`ConfigError`] describing why the write was rejected.
    pub fn apply_update(
        &mut self,
        field: ConfigField,
        raw: &[u8],
    ) -> Result<UpdateOutcome, ConfigError> {
        if raw.len() > MAX_WRITE_BYTES {
            return Err(ConfigError::PayloadTooLarge);
        }
        let text = core::str::from_utf8(raw).map_err(|_| ConfigError::NotUtf8)?;
        let value = normalize(field, text);
        validate(field, &value)?;
        let slot = self.slot_mut(field);
        if *slot == value {
            return Ok(UpdateOutcome::Unchanged);
        }
        *slot = value;
        self.revision = self.revision.wrapping_add(1);
        self.dirty = true;
        Ok(UpdateOutcome::Changed)
    }

    fn slot_mut(&mut self, field: ConfigField) -> &mut String {
        match field {
            ConfigField::Ssid => &mut self.ssid,
            ConfigField::Password => &mut self.password,
            ConfigField::TelemetryUrl => &mut self.telemetry_url,
        }
    }
}
