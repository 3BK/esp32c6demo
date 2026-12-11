//! Provisioning configuration model, validation and the write-once lifecycle.
//!
//! All data that arrives over BLE (or is read back from NVS) is untrusted. It is
//! normalised and validated here, on the host-testable side, before it can reach
//! the Wi-Fi stack, the HTTP client or flash.
//!
//! Wi-Fi security is chosen once, at first use: WPA3 (default) or WPA2 personal with a passphrase,
//! or WPA2/WPA3 **enterprise** (EAP-TLS) with an identity, a P-384 certificate chain, an encrypted
//! PKCS#8 private key and its passphrase (REQ-PROV-013, REQ-PROV-014, REQ-ENT-001 to REQ-ENT-004).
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
    ATT_APP_CERT_NOT_P384, ATT_APP_CERT_SIGNATURE, ATT_APP_CHAIN_INVALID, ATT_APP_CHAIN_ORDER,
    ATT_APP_CHAIN_TOO_LARGE, ATT_APP_CHAIN_TOO_SHORT, ATT_APP_CONTROL_CHARACTER,
    ATT_APP_CREDENTIAL_MIX, ATT_APP_IDENTITY_INVALID, ATT_APP_INCOMPLETE, ATT_APP_KEY_INVALID,
    ATT_APP_KEY_PASSPHRASE, ATT_APP_KEY_PROTECTION, ATT_APP_KEY_TOO_LARGE, ATT_APP_MODE_INVALID,
    ATT_APP_NOT_UTF8, ATT_APP_PASSPHRASE_CHARACTERS, ATT_APP_PASSPHRASE_LENGTH,
    ATT_APP_PEM_FORMAT, ATT_APP_SSID_TOO_LONG, ATT_APP_URL_AUTHORITY, ATT_APP_URL_CREDENTIALS,
    ATT_APP_URL_INVALID_CHARACTER, ATT_APP_URL_SCHEME, ATT_APP_URL_TOO_LONG,
    ATT_APP_WPA3_PASSPHRASE, ATT_INVALID_VALUE_LENGTH, ATT_WRITE_NOT_PERMITTED, COMMIT_COMMAND,
    MAX_ENT_CHAIN_BYTES, MAX_ENT_KEY_BYTES, MAX_PASSPHRASE_BYTES, MAX_SSID_BYTES, MAX_URL_BYTES,
    MAX_WRITE_BYTES, MIN_PASSPHRASE_BYTES, MODE_WPA2, MODE_WPA2_ENTERPRISE, MODE_WPA3,
    MODE_WPA3_ENTERPRISE, PSK_HEX_BYTES,
};
use crate::enterprise::{validate_chain, validate_identity, validate_key, validate_key_passphrase};
use crate::pem::{is_pem_text_byte, normalize_pem, split_first_block};
use crate::telemetry::redact_url;

/// The provisionable settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigField {
    Ssid,
    Password,
    Mode,
    TelemetryUrl,
    /// EAP outer identity (enterprise modes).
    Identity,
    /// PEM certificate chain, leaf first (enterprise modes). Uploaded in chunks.
    Chain,
    /// Encrypted PKCS#8 private key in PEM (enterprise modes). Uploaded in chunks.
    Key,
    /// Passphrase of the private key (enterprise modes).
    KeyPassphrase,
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
            Self::Identity => "EAP identity",
            Self::Chain => "certificate chain",
            Self::Key => "private key",
            Self::KeyPassphrase => "private key passphrase",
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
            Self::Identity => "identity",
            Self::Chain => "chain",
            Self::Key => "key",
            Self::KeyPassphrase => "keypass",
        }
    }
}

/// Wi-Fi security mode chosen at first use. WPA3-Personal (SAE) is the default; everything else
/// must be selected explicitly. `Wpa3Enterprise` is WPA3-Enterprise **192-bit** (Suite-B).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WifiMode {
    #[default]
    Wpa3,
    Wpa2,
    Wpa2Enterprise,
    Wpa3Enterprise,
}

impl WifiMode {
    /// Contract / NVS spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wpa3 => MODE_WPA3,
            Self::Wpa2 => MODE_WPA2,
            Self::Wpa2Enterprise => MODE_WPA2_ENTERPRISE,
            Self::Wpa3Enterprise => MODE_WPA3_ENTERPRISE,
        }
    }

    /// True for the two enterprise (EAP-TLS) modes.
    #[must_use]
    pub const fn is_enterprise(self) -> bool {
        matches!(self, Self::Wpa2Enterprise | Self::Wpa3Enterprise)
    }

    /// Case-insensitive, whitespace-trimmed parse of `wpa3`, `wpa2`, `wpa3-enterprise` and
    /// `wpa2-enterprise`.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let value = raw.trim();
        if value.eq_ignore_ascii_case(MODE_WPA3) {
            Some(Self::Wpa3)
        } else if value.eq_ignore_ascii_case(MODE_WPA2) {
            Some(Self::Wpa2)
        } else if value.eq_ignore_ascii_case(MODE_WPA3_ENTERPRISE) {
            Some(Self::Wpa3Enterprise)
        } else if value.eq_ignore_ascii_case(MODE_WPA2_ENTERPRISE) {
            Some(Self::Wpa2Enterprise)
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
    IdentityInvalid,
    PemFormat,
    ChainTooLarge,
    KeyTooLarge,
    ChainTooShort,
    ChainInvalid,
    ChainOrder,
    CertNotP384,
    CertSignature,
    KeyInvalid,
    KeyProtection,
    KeyPassphrase,
    CredentialMix,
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
            Self::IdentityInvalid => "identity-invalid",
            Self::PemFormat => "pem-format",
            Self::ChainTooLarge => "chain-too-large",
            Self::KeyTooLarge => "key-too-large",
            Self::ChainTooShort => "chain-too-short",
            Self::ChainInvalid => "chain-invalid",
            Self::ChainOrder => "chain-order",
            Self::CertNotP384 => "cert-not-p384",
            Self::CertSignature => "cert-signature",
            Self::KeyInvalid => "key-invalid",
            Self::KeyProtection => "key-protection",
            Self::KeyPassphrase => "keypass-invalid",
            Self::CredentialMix => "credential-mix",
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
            Self::IdentityInvalid => ATT_APP_IDENTITY_INVALID,
            Self::PemFormat => ATT_APP_PEM_FORMAT,
            Self::ChainTooLarge => ATT_APP_CHAIN_TOO_LARGE,
            Self::KeyTooLarge => ATT_APP_KEY_TOO_LARGE,
            Self::ChainTooShort => ATT_APP_CHAIN_TOO_SHORT,
            Self::ChainInvalid => ATT_APP_CHAIN_INVALID,
            Self::ChainOrder => ATT_APP_CHAIN_ORDER,
            Self::CertNotP384 => ATT_APP_CERT_NOT_P384,
            Self::CertSignature => ATT_APP_CERT_SIGNATURE,
            Self::KeyInvalid => ATT_APP_KEY_INVALID,
            Self::KeyProtection => ATT_APP_KEY_PROTECTION,
            Self::KeyPassphrase => ATT_APP_KEY_PASSPHRASE,
            Self::CredentialMix => ATT_APP_CREDENTIAL_MIX,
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
            Self::ModeInvalid => {
                "security mode must be wpa3, wpa2, wpa3-enterprise or wpa2-enterprise"
            }
            Self::UrlTooLong => "URL too long",
            Self::UrlInvalidCharacter => "URL must be printable ASCII without spaces",
            Self::UrlScheme => "URL scheme not permitted (https is required)",
            Self::UrlCredentials => "URL must not embed credentials",
            Self::UrlAuthority => "URL host or port is malformed",
            Self::Incomplete => "SSID, passphrase and telemetry URL must all be set before commit",
            Self::Locked => "configuration is locked; a factory reset is required to change it",
            Self::Faulted => "stored configuration is invalid; a factory reset is required",
            Self::IdentityInvalid => "EAP identity must be 1-64 printable ASCII characters, no spaces",
            Self::PemFormat => "not plain PEM text (printable ASCII, RFC 7468 armour, canonical base64)",
            Self::ChainTooLarge => "certificate chain too large",
            Self::KeyTooLarge => "private key too large",
            Self::ChainTooShort => "the chain needs the leaf certificate and at least one issuing CA",
            Self::ChainInvalid => "a certificate in the chain is not well-formed",
            Self::ChainOrder => "the chain must be leaf first, each certificate issued by the next",
            Self::CertNotP384 => "every certificate must carry an EC P-384 public key",
            Self::CertSignature => "every certificate must be signed with ECDSA and SHA-384",
            Self::KeyInvalid => "the key must be one PKCS#8 ENCRYPTED PRIVATE KEY PEM block",
            Self::KeyProtection => {
                "the key must use PBES2 with PBKDF2 (HMAC-SHA-384 or -512) and AES-256-CBC"
            }
            Self::KeyPassphrase => "key passphrase must be 8-128 printable ASCII characters",
            Self::CredentialMix => {
                "enterprise credentials and a Wi-Fi passphrase must not be staged together"
            }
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

/// Identities: surrounding whitespace is trimmed.
#[must_use]
pub fn normalize_identity(raw: &str) -> String {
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
pub fn scrub(text: &mut String) {
    let mut bytes = core::mem::take(text).into_bytes();
    bytes.iter_mut().for_each(|byte| *byte = 0);
    core::hint::black_box(&bytes);
}

/// The EAP-TLS credentials of an enterprise configuration (REQ-ENT-003). The key is encrypted
/// (PKCS#8) but its passphrase is stored beside it, which the firmware needs for every
/// reconnect; protection at rest therefore comes from flash and NVS encryption, not from the
/// PKCS#8 envelope. `Debug` never shows the key or the passphrase; both are overwritten on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct EnterpriseCredentials {
    pub identity: String,
    /// Normalised PEM chain: the client (leaf) certificate first, then the issuing CAs.
    pub chain_pem: String,
    /// Normalised PEM `ENCRYPTED PRIVATE KEY`.
    pub key_pem: String,
    pub key_passphrase: String,
}

impl EnterpriseCredentials {
    /// The whole chain, presented to the RADIUS server as the client certificate.
    #[must_use]
    pub fn client_certificate_pem(&self) -> &str {
        &self.chain_pem
    }

    /// Every certificate after the leaf: the trust anchors for the RADIUS server's certificate.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        split_first_block(&self.chain_pem).map_or("", |(_, issuers)| issuers)
    }
}

impl Drop for EnterpriseCredentials {
    fn drop(&mut self) {
        scrub(&mut self.key_passphrase);
        scrub(&mut self.key_pem);
    }
}

impl fmt::Debug for EnterpriseCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnterpriseCredentials")
            .field("identity", &self.identity)
            .field("chain_bytes", &self.chain_pem.len())
            .field("key", &"<redacted>")
            .field("key_passphrase", &"<redacted>")
            .finish()
    }
}

/// The complete, validated configuration. Its `Debug` output never contains the
/// passphrase and reduces the URL to scheme and host (REQ-SEC-001). The passphrase is
/// overwritten when the value is dropped. In an enterprise mode `password` is empty and
/// `enterprise` is set; in a personal mode it is the other way round.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceConfig {
    pub ssid: String,
    pub password: String,
    pub mode: WifiMode,
    pub telemetry_url: String,
    pub enterprise: Option<EnterpriseCredentials>,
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
            .field("enterprise", &self.enterprise)
            .finish()
    }
}

/// Borrowed enterprise values on their way into [`build_config`].
struct EnterpriseInput<'a> {
    identity: &'a str,
    chain_pem: &'a str,
    key_pem: &'a str,
    key_passphrase: &'a str,
}

/// Validate a complete configuration (used by commit and by loading from NVS).
fn build_config(
    ssid: &str,
    password: &str,
    mode: WifiMode,
    url: &str,
    enterprise: Option<EnterpriseInput<'_>>,
) -> Result<DeviceConfig, ConfigError> {
    if ssid.is_empty() || url.is_empty() {
        return Err(ConfigError::Incomplete);
    }
    validate_ssid(ssid)?;
    let credentials = if mode.is_enterprise() {
        if !password.is_empty() {
            return Err(ConfigError::CredentialMix);
        }
        let Some(input) = enterprise else {
            return Err(ConfigError::Incomplete);
        };
        if input.identity.is_empty()
            || input.chain_pem.is_empty()
            || input.key_pem.is_empty()
            || input.key_passphrase.is_empty()
        {
            return Err(ConfigError::Incomplete);
        }
        validate_identity(input.identity)?;
        let chain_pem = normalize_pem(input.chain_pem);
        validate_chain(&chain_pem)?;
        let key_pem = normalize_pem(input.key_pem);
        validate_key(&key_pem)?;
        validate_key_passphrase(input.key_passphrase)?;
        Some(EnterpriseCredentials {
            identity: input.identity.to_string(),
            chain_pem,
            key_pem,
            key_passphrase: input.key_passphrase.to_string(),
        })
    } else {
        if enterprise.is_some() {
            return Err(ConfigError::CredentialMix);
        }
        validate_passphrase_for_mode(mode, password)?;
        None
    };
    validate_telemetry_url(url)?;
    Ok(DeviceConfig {
        ssid: ssid.to_string(),
        password: password.to_string(),
        mode,
        telemetry_url: url.to_string(),
        enterprise: credentials,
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
    identity: Option<String>,
    chain_pem: Option<String>,
    key_pem: Option<String>,
    key_passphrase: Option<String>,
}

impl Staged {
    fn has_enterprise_values(&self) -> bool {
        self.identity.is_some()
            || self.chain_pem.is_some()
            || self.key_pem.is_some()
            || self.key_passphrase.is_some()
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        for secret in [
            self.password.as_mut(),
            self.key_passphrase.as_mut(),
            self.key_pem.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            scrub(secret);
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

/// Everything the firmware reads back from storage. `Copy`, borrowed, and deliberately without
/// `Debug` (it holds secrets).
#[derive(Clone, Copy, Default)]
pub struct StoredValues<'a> {
    /// The commit marker is present.
    pub done: bool,
    pub ssid: Option<&'a str>,
    pub password: Option<&'a str>,
    pub mode: Option<&'a str>,
    pub telemetry_url: Option<&'a str>,
    pub identity: Option<&'a str>,
    pub chain_pem: Option<&'a str>,
    pub key_pem: Option<&'a str>,
    pub key_passphrase: Option<&'a str>,
}

/// REQ-PROV-012: true when what was read back from storage is exactly `config`. Used to confirm
/// a persist before the device locks.
#[must_use]
pub fn stored_values_match(config: &DeviceConfig, values: &StoredValues<'_>) -> bool {
    let reloaded = Provisioning::from_stored_values(&StoredValues {
        done: true,
        ..*values
    });
    reloaded.config() == Some(config)
}

/// [`stored_values_match`] for a personal (passphrase) configuration.
#[must_use]
pub fn stored_matches(
    config: &DeviceConfig,
    ssid: Option<&str>,
    password: Option<&str>,
    mode: Option<&str>,
    telemetry_url: Option<&str>,
) -> bool {
    stored_values_match(
        config,
        &StoredValues {
            done: true,
            ssid,
            password,
            mode,
            telemetry_url,
            ..StoredValues::default()
        },
    )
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
            .field("staged_identity", &self.staged.identity.is_some())
            .field("staged_chain_bytes", &self.staged.chain_pem.as_ref().map(String::len))
            .field("staged_key_bytes", &self.staged.key_pem.as_ref().map(String::len))
            .field("staged_key_passphrase", &self.staged.key_passphrase.is_some())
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

/// REQ-PROV-014: append one uploaded chunk of PEM text to a staged value. An empty chunk clears
/// the value. Every byte must be printable ASCII or white space, and the total may not exceed
/// `max_bytes`; on any error the staged value is left as it was.
fn append_chunk(
    slot: &mut Option<String>,
    chunk: &str,
    max_bytes: usize,
    too_large: ConfigError,
) -> Result<UpdateOutcome, ConfigError> {
    if chunk.is_empty() {
        return Ok(if slot.take().is_some() {
            UpdateOutcome::Changed
        } else {
            UpdateOutcome::Unchanged
        });
    }
    if !chunk.bytes().all(is_pem_text_byte) {
        return Err(ConfigError::PemFormat);
    }
    let current = slot.as_deref().map_or(0, str::len);
    if current + chunk.len() > max_bytes {
        return Err(too_large);
    }
    slot.get_or_insert_with(String::new).push_str(chunk);
    Ok(UpdateOutcome::Changed)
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

    /// REQ-PROV-006: build the state from what was read back from NVS (personal configurations).
    /// See [`Provisioning::from_stored_values`].
    #[must_use]
    pub fn from_stored(
        done: bool,
        ssid: Option<&str>,
        password: Option<&str>,
        mode: Option<&str>,
        telemetry_url: Option<&str>,
    ) -> Self {
        Self::from_stored_values(&StoredValues {
            done,
            ssid,
            password,
            mode,
            telemetry_url,
            ..StoredValues::default()
        })
    }

    /// REQ-PROV-006: build the state from what was read back from NVS.
    ///
    /// - no commit marker: `Unprovisioned`; stray values (an interrupted commit, or data from
    ///   firmware older than 0.4.0) are ignored and later overwritten;
    /// - marker and valid values: `Locked`;
    /// - marker but missing or invalid values: `Faulted` (nothing may be written).
    #[must_use]
    pub fn from_stored_values(values: &StoredValues<'_>) -> Self {
        if !values.done {
            return Self::new();
        }
        match Self::build_stored(values) {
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

    fn build_stored(values: &StoredValues<'_>) -> Option<DeviceConfig> {
        let ssid = normalize_ssid(values.ssid?);
        let mode = WifiMode::parse(values.mode?)?;
        let url = normalize_telemetry_url(values.telemetry_url?);
        if mode.is_enterprise() {
            let password = values.password.map(normalize_password).unwrap_or_default();
            let identity = normalize_identity(values.identity?);
            let key_passphrase = normalize_password(values.key_passphrase?);
            let input = EnterpriseInput {
                identity: &identity,
                chain_pem: values.chain_pem?,
                key_pem: values.key_pem?,
                key_passphrase: &key_passphrase,
            };
            build_config(&ssid, &password, mode, &url, Some(input)).ok()
        } else {
            if values.identity.is_some()
                || values.chain_pem.is_some()
                || values.key_pem.is_some()
                || values.key_passphrase.is_some()
            {
                return None;
            }
            let password = normalize_password(values.password?);
            build_config(&ssid, &password, mode, &url, None).ok()
        }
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

    /// The mode that a commit would use: the staged one, or WPA3-Personal by default.
    fn staged_mode(&self) -> WifiMode {
        self.staged.mode.unwrap_or_default()
    }

    /// REQ-PROV-013: true when the staged credentials do not belong to the staged mode: a Wi-Fi
    /// passphrase together with an enterprise mode, or enterprise material with a personal mode.
    fn credential_mix(&self) -> bool {
        if self.staged_mode().is_enterprise() {
            self.staged.password.is_some()
        } else {
            self.staged.has_enterprise_values()
        }
    }

    /// Required fields that have not been staged yet (the mode is optional: WPA3 by default).
    /// A personal mode needs the passphrase; an enterprise mode needs the identity, the chain,
    /// the key and the key passphrase instead.
    #[must_use]
    pub fn missing_fields(&self) -> Vec<ConfigField> {
        let mut missing = Vec::new();
        if self.staged.ssid.is_none() {
            missing.push(ConfigField::Ssid);
        }
        if self.staged_mode().is_enterprise() {
            if self.staged.identity.is_none() {
                missing.push(ConfigField::Identity);
            }
            if self.staged.chain_pem.is_none() {
                missing.push(ConfigField::Chain);
            }
            if self.staged.key_pem.is_none() {
                missing.push(ConfigField::Key);
            }
            if self.staged.key_passphrase.is_none() {
                missing.push(ConfigField::KeyPassphrase);
            }
        } else if self.staged.password.is_none() {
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
        if self.credential_mix() {
            return CommitReadiness::Invalid(ConfigError::CredentialMix);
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
    /// corrected until `commit`. An empty SSID, URL, identity, key passphrase, chain or key
    /// clears the staged value. The chain and the key are **appended** chunk by chunk (REQ-PROV-014).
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
            ConfigField::Identity => {
                let value = normalize_identity(text);
                if !value.is_empty() {
                    validate_identity(&value)?;
                }
                set_slot(&mut self.staged.identity, non_empty(value))
            }
            ConfigField::Chain => append_chunk(
                &mut self.staged.chain_pem,
                text,
                MAX_ENT_CHAIN_BYTES,
                ConfigError::ChainTooLarge,
            )?,
            ConfigField::Key => append_chunk(
                &mut self.staged.key_pem,
                text,
                MAX_ENT_KEY_BYTES,
                ConfigError::KeyTooLarge,
            )?,
            ConfigField::KeyPassphrase => {
                let value = normalize_password(text);
                if !value.is_empty() {
                    validate_key_passphrase(&value)?;
                }
                set_slot(&mut self.staged.key_passphrase, non_empty(value))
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
        if self.credential_mix() {
            return Err(ConfigError::CredentialMix);
        }
        let mode = self.staged_mode();
        let ssid = self.staged.ssid.as_deref().ok_or(ConfigError::Incomplete)?;
        let url = self
            .staged
            .telemetry_url
            .as_deref()
            .ok_or(ConfigError::Incomplete)?;
        if mode.is_enterprise() {
            let input = EnterpriseInput {
                identity: self
                    .staged
                    .identity
                    .as_deref()
                    .ok_or(ConfigError::Incomplete)?,
                chain_pem: self
                    .staged
                    .chain_pem
                    .as_deref()
                    .ok_or(ConfigError::Incomplete)?,
                key_pem: self
                    .staged
                    .key_pem
                    .as_deref()
                    .ok_or(ConfigError::Incomplete)?,
                key_passphrase: self
                    .staged
                    .key_passphrase
                    .as_deref()
                    .ok_or(ConfigError::Incomplete)?,
            };
            build_config(ssid, "", mode, url, Some(input))
        } else {
            let password = self
                .staged
                .password
                .as_deref()
                .ok_or(ConfigError::Incomplete)?;
            build_config(ssid, password, mode, url, None)
        }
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
