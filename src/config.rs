//! Provisioning configuration model, validation and the write-once lifecycle.
//!
//! All data that arrives over BLE (or is read back from NVS) is untrusted. It is
//! normalised and validated here, on the host-testable side, before it can reach
//! the Wi-Fi stack, the HTTP client or flash.
//!
//! Lifecycle (REQ-PROV-008, REQ-PROV-009):
//!
//! ```text
//!  Unprovisioned --stage*--> Unprovisioned --commit (validated, persisted)--> Locked
//!        ^                                                                       |
//!        +------------------------ factory reset (physical) ---------------------+
//!  Faulted: a committed configuration was found but is invalid; nothing can be written.
//! ```
//!
//! Values are only *staged* in RAM until `commit`; nothing is persisted and nothing
//! reaches the Wi-Fi stack before then. After `commit` (or in `Faulted`) every write
//! is rejected until a factory reset erases the stored configuration.

use core::fmt;

use crate::contract::{
    ATT_APP_CONTROL_CHARACTER, ATT_APP_INCOMPLETE, ATT_APP_MODE_INVALID, ATT_APP_NOT_UTF8,
    ATT_APP_PASSPHRASE_CHARACTERS, ATT_APP_PASSPHRASE_LENGTH, ATT_APP_SSID_TOO_LONG,
    ATT_APP_URL_AUTHORITY, ATT_APP_URL_CREDENTIALS, ATT_APP_URL_INVALID_CHARACTER,
    ATT_APP_URL_SCHEME, ATT_APP_URL_TOO_LONG, ATT_APP_WPA3_PASSPHRASE, ATT_INVALID_VALUE_LENGTH,
    ATT_WRITE_NOT_PERMITTED, COMMIT_COMMAND, MAX_PASSPHRASE_BYTES, MAX_SSID_BYTES, MAX_URL_BYTES,
    MAX_WRITE_BYTES, MIN_PASSPHRASE_BYTES, MODE_WPA2, MODE_WPA3, PSK_HEX_BYTES,
};
use crate::telemetry::redact_url;

/// The provisionable settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigField {
    Ssid,
    Password,
    Mode,
    TelemetryUrl,
}

impl ConfigField {
    /// Human-readable label that is safe to log (never contains a value).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ssid => "Wi-Fi SSID",
            Self::Password => "Wi-Fi passphrase",
            Self::Mode => "Wi-Fi security mode",
            Self::TelemetryUrl => "telemetry URL",
        }
    }

    /// Short machine-readable name used in status strings (`ssid`, `password`, `mode`, `url`).
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Ssid => "ssid",
            Self::Password => "password",
            Self::Mode => "mode",
            Self::TelemetryUrl => "url",
        }
    }
}

/// Wi-Fi security mode chosen at first use. WPA3 (SAE) is the default; WPA2 must be
/// selected explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WifiMode {
    #[default]
    Wpa3,
    Wpa2,
}

impl WifiMode {
    /// Contract / NVS spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wpa3 => MODE_WPA3,
            Self::Wpa2 => MODE_WPA2,
        }
    }

    /// Case-insensitive, whitespace-trimmed parse of `wpa3` / `wpa2`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let value = raw.trim();
        if value.eq_ignore_ascii_case(MODE_WPA3) {
            Some(Self::Wpa3)
        } else if value.eq_ignore_ascii_case(MODE_WPA2) {
            Some(Self::Wpa2)
        } else {
            None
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
    Wpa3Passphrase,
    ModeInvalid,
    UrlTooLong,
    UrlInvalidCharacter,
    UrlScheme,
    UrlCredentials,
    UrlAuthority,
    Incomplete,
    Locked,
    Faulted,
}

impl ConfigError {
    /// Short machine-readable name, safe to log and to publish in the status characteristic.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::PayloadTooLarge => "payload-too-large",
            Self::NotUtf8 => "not-utf8",
            Self::SsidTooLong => "ssid-too-long",
            Self::ControlCharacter => "control-character",
            Self::PassphraseLength => "passphrase-length",
            Self::PassphraseCharacters => "passphrase-characters",
            Self::Wpa3Passphrase => "wpa3-key",
            Self::ModeInvalid => "mode-invalid",
            Self::UrlTooLong => "url-too-long",
            Self::UrlInvalidCharacter => "url-character",
            Self::UrlScheme => "url-scheme",
            Self::UrlCredentials => "url-credentials",
            Self::UrlAuthority => "url-authority",
            Self::Incomplete => "incomplete",
            Self::Locked => "locked",
            Self::Faulted => "fault",
        }
    }

    /// REQ-GATT-002: ATT error code returned to the BLE client for a rejected write. The
    /// application range (128..=159) tells the client *why* without exposing any value.
    #[must_use]
    pub const fn att_code(self) -> u8 {
        match self {
            Self::PayloadTooLarge => ATT_INVALID_VALUE_LENGTH,
            Self::Locked | Self::Faulted => ATT_WRITE_NOT_PERMITTED,
            Self::NotUtf8 => ATT_APP_NOT_UTF8,
            Self::SsidTooLong => ATT_APP_SSID_TOO_LONG,
            Self::ControlCharacter => ATT_APP_CONTROL_CHARACTER,
            Self::PassphraseLength => ATT_APP_PASSPHRASE_LENGTH,
            Self::PassphraseCharacters => ATT_APP_PASSPHRASE_CHARACTERS,
            Self::Wpa3Passphrase => ATT_APP_WPA3_PASSPHRASE,
            Self::ModeInvalid => ATT_APP_MODE_INVALID,
            Self::UrlTooLong => ATT_APP_URL_TOO_LONG,
            Self::UrlInvalidCharacter => ATT_APP_URL_INVALID_CHARACTER,
            Self::UrlScheme => ATT_APP_URL_SCHEME,
            Self::UrlCredentials => ATT_APP_URL_CREDENTIALS,
            Self::UrlAuthority => ATT_APP_URL_AUTHORITY,
            Self::Incomplete => ATT_APP_INCOMPLETE,
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::PayloadTooLarge => "payload too large",
            Self::NotUtf8 => "payload is not valid UTF-8",
            Self::SsidTooLong => "SSID longer than 32 bytes",
            Self::ControlCharacter => "value contains a control character",
            Self::PassphraseLength => {
                "passphrase must be 8-63 characters (or 64 hex digits in WPA2 mode)"
            }
            Self::PassphraseCharacters => "passphrase contains unsupported characters",
            Self::Wpa3Passphrase => "a 64-digit hexadecimal key is valid only in WPA2 mode",
            Self::ModeInvalid => "security mode must be wpa3 or wpa2",
            Self::UrlTooLong => "URL too long",
            Self::UrlInvalidCharacter => "URL must be printable ASCII without spaces",
            Self::UrlScheme => "URL scheme not permitted (https is required)",
            Self::UrlCredentials => "URL must not embed credentials",
            Self::UrlAuthority => "URL host or port is malformed",
            Self::Incomplete => "SSID, passphrase and telemetry URL must all be set before commit",
            Self::Locked => "configuration is locked; a factory reset is required to change it",
            Self::Faulted => "stored configuration is invalid; a factory reset is required",
        };
        f.write_str(message)
    }
}

impl std::error::Error for ConfigError {}

/// Result of staging a write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateOutcome {
    Changed,
    Unchanged,
}

/// Why a commit did not complete: the staged values were rejected, or persisting failed
/// (in which case the device stays unprovisioned and the client may retry).
#[derive(Debug, PartialEq, Eq)]
pub enum CommitError<E> {
    Rejected(ConfigError),
    Persist(E),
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

/// True only for the exact commit payload.
#[must_use]
pub fn is_commit_command(raw: &[u8]) -> bool {
    raw == COMMIT_COMMAND.as_bytes()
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

/// REQ-PROV-002: 8-63 printable ASCII characters, or exactly 64 hex digits (WPA2 raw
/// key). An empty passphrase (open network) is accepted only with `insecure-lab`.
/// The mode-dependent rule is applied by [`validate_passphrase_for_mode`].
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

/// REQ-PROV-007: WPA3 (SAE) takes a password, never a raw 64-digit key, so that form is
/// accepted only in WPA2 mode.
///
/// # Errors
/// Any error of [`validate_passphrase`], or [`ConfigError::Wpa3Passphrase`].
pub fn validate_passphrase_for_mode(mode: WifiMode, passphrase: &str) -> Result<(), ConfigError> {
    validate_passphrase(passphrase)?;
    if mode == WifiMode::Wpa3 && passphrase.len() == PSK_HEX_BYTES {
        return Err(ConfigError::Wpa3Passphrase);
    }
    Ok(())
}

/// REQ-PROV-003: empty (unset) or an `https://` URL of at most 255 printable-ASCII
/// bytes with a well-formed host/port and no embedded credentials. Plain HTTP is
/// accepted only with `insecure-lab`.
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

// --- Committed configuration ---------------------------------------------------

/// Best-effort overwrite of a secret before its memory is released (REQ-SEC-013). Copies the
/// allocator or the BLE stack made earlier are not reachable from here, so this narrows the
/// exposure window; it is not a guarantee.
fn scrub(text: &mut String) {
    let mut bytes = core::mem::take(text).into_bytes();
    bytes.iter_mut().for_each(|byte| *byte = 0);
    core::hint::black_box(&bytes);
}

/// The complete, validated configuration. Its `Debug` output never contains the
/// passphrase and reduces the URL to scheme and host (REQ-SEC-001). The passphrase is
/// overwritten when the value is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceConfig {
    pub ssid: String,
    pub password: String,
    pub mode: WifiMode,
    pub telemetry_url: String,
}

impl Drop for DeviceConfig {
    fn drop(&mut self) {
        scrub(&mut self.password);
    }
}

impl fmt::Debug for DeviceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceConfig")
            .field("ssid", &self.ssid)
            .field("password", &"<redacted>")
            .field("mode", &self.mode)
            .field("telemetry_url", &redact_url(&self.telemetry_url))
            .finish()
    }
}

/// Validate a complete configuration (used by commit and by loading from NVS).
fn build_config(
    ssid: &str,
    password: &str,
    mode: WifiMode,
    url: &str,
) -> Result<DeviceConfig, ConfigError> {
    if ssid.is_empty() || url.is_empty() {
        return Err(ConfigError::Incomplete);
    }
    validate_ssid(ssid)?;
    validate_passphrase_for_mode(mode, password)?;
    validate_telemetry_url(url)?;
    Ok(DeviceConfig {
        ssid: ssid.to_string(),
        password: password.to_string(),
        mode,
        telemetry_url: url.to_string(),
    })
}

// --- Lifecycle -----------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisioningState {
    /// No committed configuration: writes are staged, nothing is persisted.
    Unprovisioned,
    /// A valid configuration is committed: every write is rejected.
    Locked,
    /// A commit marker exists but the stored values are invalid: every write is rejected.
    Faulted,
}

#[derive(Clone, Default, PartialEq, Eq)]
struct Staged {
    ssid: Option<String>,
    password: Option<String>,
    mode: Option<WifiMode>,
    telemetry_url: Option<String>,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some(password) = self.password.as_mut() {
            scrub(password);
        }
    }
}

/// What a `commit` would do right now (REQ-PROV-011). Published in the status characteristic so
/// the operator can see whether the staged values are complete before committing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitReadiness {
    /// All required values are staged and consistent: `commit` will be attempted.
    Ready,
    /// Required values are still missing.
    Missing(Vec<ConfigField>),
    /// Values are complete but inconsistent (for example a raw hex key in WPA3 mode).
    Invalid(ConfigError),
    /// The device is locked or faulted: nothing can be committed.
    Closed,
}

/// REQ-PROV-012: true when what was read back from storage is exactly `config`. Used to confirm
/// a persist before the device locks.
#[must_use]
pub fn stored_matches(
    config: &DeviceConfig,
    ssid: Option<&str>,
    password: Option<&str>,
    mode: Option<&str>,
    telemetry_url: Option<&str>,
) -> bool {
    let reloaded = Provisioning::from_stored(true, ssid, password, mode, telemetry_url);
    reloaded.config() == Some(config)
}

/// Write-once provisioning state machine.
#[derive(Clone, PartialEq, Eq)]
pub struct Provisioning {
    state: ProvisioningState,
    staged: Staged,
    committed: Option<DeviceConfig>,
}

impl Default for Provisioning {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Provisioning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provisioning")
            .field("state", &self.state)
            .field("staged_ssid", &self.staged.ssid.is_some())
            .field("staged_password", &self.staged.password.is_some())
            .field("staged_mode", &self.staged.mode)
            .field("staged_telemetry_url", &self.staged.telemetry_url.is_some())
            .field("committed", &self.committed)
            .finish()
    }
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

fn set_slot(slot: &mut Option<String>, value: Option<String>) -> UpdateOutcome {
    if *slot == value {
        UpdateOutcome::Unchanged
    } else {
        *slot = value;
        UpdateOutcome::Changed
    }
}

impl Provisioning {
    /// First-use state: nothing committed, nothing staged.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: ProvisioningState::Unprovisioned,
            staged: Staged::default(),
            committed: None,
        }
    }

    /// REQ-PROV-006: build the state from what was read back from NVS.
    ///
    /// - no commit marker: `Unprovisioned`; stray values (an interrupted commit, or data from
    ///   firmware older than 0.4.0) are ignored and later overwritten;
    /// - marker and valid values: `Locked`;
    /// - marker but missing or invalid values: `Faulted` (nothing may be written).
    #[must_use]
    pub fn from_stored(
        done: bool,
        ssid: Option<&str>,
        password: Option<&str>,
        mode: Option<&str>,
        telemetry_url: Option<&str>,
    ) -> Self {
        if !done {
            return Self::new();
        }
        match Self::build_stored(ssid, password, mode, telemetry_url) {
            Some(config) => Self {
                state: ProvisioningState::Locked,
                staged: Staged::default(),
                committed: Some(config),
            },
            None => Self {
                state: ProvisioningState::Faulted,
                staged: Staged::default(),
                committed: None,
            },
        }
    }

    fn build_stored(
        ssid: Option<&str>,
        password: Option<&str>,
        mode: Option<&str>,
        telemetry_url: Option<&str>,
    ) -> Option<DeviceConfig> {
        let ssid = normalize_ssid(ssid?);
        let password = normalize_password(password?);
        let mode = WifiMode::parse(mode?)?;
        let url = normalize_telemetry_url(telemetry_url?);
        build_config(&ssid, &password, mode, &url).ok()
    }

    #[must_use]
    pub const fn state(&self) -> ProvisioningState {
        self.state
    }

    /// The committed configuration, once `Locked`.
    #[must_use]
    pub const fn config(&self) -> Option<&DeviceConfig> {
        self.committed.as_ref()
    }

    /// Required fields that have not been staged yet (the mode is optional: WPA3 by default).
    #[must_use]
    pub fn missing_fields(&self) -> Vec<ConfigField> {
        let mut missing = Vec::new();
        if self.staged.ssid.is_none() {
            missing.push(ConfigField::Ssid);
        }
        if self.staged.password.is_none() {
            missing.push(ConfigField::Password);
        }
        if self.staged.telemetry_url.is_none() {
            missing.push(ConfigField::TelemetryUrl);
        }
        missing
    }

    /// REQ-PROV-010: forget everything staged so far. Called whenever a BLE connection starts or
    /// ends, so a commit can only act on values written during the same connection. Returns true
    /// when something was discarded. No effect once locked or faulted.
    pub fn clear_staged(&mut self) -> bool {
        if self.state != ProvisioningState::Unprovisioned || self.staged == Staged::default() {
            return false;
        }
        self.staged = Staged::default();
        true
    }

    /// REQ-PROV-011: what a commit would do right now.
    #[must_use]
    pub fn readiness(&self) -> CommitReadiness {
        if self.state != ProvisioningState::Unprovisioned {
            return CommitReadiness::Closed;
        }
        let missing = self.missing_fields();
        if !missing.is_empty() {
            return CommitReadiness::Missing(missing);
        }
        match self.prepare_commit() {
            Ok(_) => CommitReadiness::Ready,
            Err(error) => CommitReadiness::Invalid(error),
        }
    }

    /// REQ-SEC-013: factory reset of the in-memory state. Drops the committed configuration and
    /// everything staged (overwriting the passphrases) and returns to `Unprovisioned`. The caller
    /// erases storage first, while holding the same lock that serialises `commit`.
    pub fn wipe(&mut self) {
        self.committed = None;
        self.staged = Staged::default();
        self.state = ProvisioningState::Unprovisioned;
    }

    const fn ensure_writable(&self) -> Result<(), ConfigError> {
        match self.state {
            ProvisioningState::Unprovisioned => Ok(()),
            ProvisioningState::Locked => Err(ConfigError::Locked),
            ProvisioningState::Faulted => Err(ConfigError::Faulted),
        }
    }

    /// REQ-PROV-004/005/009: stage one untrusted BLE write.
    ///
    /// On any error the state is left untouched. Staged values live in RAM only and may be
    /// corrected until `commit`. An empty SSID or URL clears the staged value.
    ///
    /// # Errors
    /// [`ConfigError::Locked`] / [`ConfigError::Faulted`] unless unprovisioned, otherwise the
    /// validation error for the value.
    pub fn stage(&mut self, field: ConfigField, raw: &[u8]) -> Result<UpdateOutcome, ConfigError> {
        self.ensure_writable()?;
        if raw.len() > MAX_WRITE_BYTES {
            return Err(ConfigError::PayloadTooLarge);
        }
        let text = core::str::from_utf8(raw).map_err(|_| ConfigError::NotUtf8)?;
        let outcome = match field {
            ConfigField::Ssid => {
                let value = normalize_ssid(text);
                validate_ssid(&value)?;
                set_slot(&mut self.staged.ssid, non_empty(value))
            }
            ConfigField::Password => {
                let value = normalize_password(text);
                validate_passphrase(&value)?;
                set_slot(&mut self.staged.password, Some(value))
            }
            ConfigField::Mode => {
                let mode = WifiMode::parse(text).ok_or(ConfigError::ModeInvalid)?;
                if self.staged.mode == Some(mode) {
                    UpdateOutcome::Unchanged
                } else {
                    self.staged.mode = Some(mode);
                    UpdateOutcome::Changed
                }
            }
            ConfigField::TelemetryUrl => {
                let value = normalize_telemetry_url(text);
                validate_telemetry_url(&value)?;
                set_slot(&mut self.staged.telemetry_url, non_empty(value))
            }
        };
        Ok(outcome)
    }

    /// Validate the staged values as a whole without changing any state.
    ///
    /// # Errors
    /// [`ConfigError::Incomplete`] when a required value is missing, the cross-field
    /// validation error otherwise, or `Locked` / `Faulted`.
    pub fn prepare_commit(&self) -> Result<DeviceConfig, ConfigError> {
        self.ensure_writable()?;
        let ssid = self.staged.ssid.as_deref().ok_or(ConfigError::Incomplete)?;
        let password = self
            .staged
            .password
            .as_deref()
            .ok_or(ConfigError::Incomplete)?;
        let url = self
            .staged
            .telemetry_url
            .as_deref()
            .ok_or(ConfigError::Incomplete)?;
        let mode = self.staged.mode.unwrap_or_default();
        build_config(ssid, password, mode, url)
    }

    /// REQ-PROV-008: validate, persist, then lock - in that order.
    ///
    /// `persist` must store the complete configuration durably (commit marker last). If it
    /// fails, the device stays unprovisioned and the client may retry.
    ///
    /// # Errors
    /// [`CommitError::Rejected`] when validation fails or the device is not unprovisioned;
    /// [`CommitError::Persist`] when `persist` fails.
    pub fn commit<E, F>(&mut self, persist: F) -> Result<(), CommitError<E>>
    where
        F: FnOnce(&DeviceConfig) -> Result<(), E>,
    {
        let config = self.prepare_commit().map_err(CommitError::Rejected)?;
        persist(&config).map_err(CommitError::Persist)?;
        self.committed = Some(config);
        self.state = ProvisioningState::Locked;
        self.staged = Staged::default();
        Ok(())
    }
}
