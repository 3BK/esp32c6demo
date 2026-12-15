//! Provisioning configuration model, validation and the write-once lifecycle.
//!
//! All data that arrives over BLE (or is read back from the flash store) is untrusted. It is
//! normalised and validated here, on the host-testable side, before it can reach
//! the Wi-Fi stack, the HTTP client or flash.
//!
//! Wi-Fi security is chosen once, at first use: WPA3 (default) or WPA2 personal with a passphrase,
//! or WPA2/WPA3 **enterprise** (EAP-TLS) with an identity, a P-384 certificate chain, an encrypted
//! PKCS#8 private key and its passphrase (REQ-PROV-013, REQ-PROV-014, REQ-ENT-001 to REQ-ENT-004).
//! For the enterprise modes the vault first makes a key-encryption key (`kek-init`, REQ-VAULT-001);
//! at the commit the key is decrypted, checked and sealed under it, and only the sealed record is
//! kept (REQ-VAULT-002 to REQ-VAULT-004): the committed configuration holds neither the key nor its
//! passphrase.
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
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use core::fmt;

use crate::contract::{
    ATT_APP_CERT_NOT_P384, ATT_APP_CERT_SIGNATURE, ATT_APP_CHAIN_INVALID, ATT_APP_CHAIN_ORDER,
    ATT_APP_CHAIN_TOO_LARGE, ATT_APP_CHAIN_TOO_SHORT, ATT_APP_CONTROL_CHARACTER,
    ATT_APP_CREDENTIAL_MIX, ATT_APP_IDENTITY_INVALID, ATT_APP_INCOMPLETE, ATT_APP_KEK_EXISTS,
    ATT_APP_KEY_CERT_MISMATCH, ATT_APP_KEY_INVALID, ATT_APP_KEY_PASSPHRASE, ATT_APP_KEY_PROTECTION,
    ATT_APP_KEY_TOO_LARGE, ATT_APP_KEYSTORE_INSUFFICIENT, ATT_APP_MODE_INVALID, ATT_APP_NOT_UTF8,
    ATT_APP_PASSPHRASE_CHARACTERS, ATT_APP_PASSPHRASE_LENGTH, ATT_APP_PEM_FORMAT,
    ATT_APP_SSID_TOO_LONG, ATT_APP_URL_AUTHORITY, ATT_APP_URL_CREDENTIALS,
    ATT_APP_URL_INVALID_CHARACTER, ATT_APP_URL_SCHEME, ATT_APP_URL_TOO_LONG, ATT_APP_VAULT,
    ATT_APP_WPA3_PASSPHRASE, ATT_INVALID_VALUE_LENGTH, ATT_WRITE_NOT_PERMITTED, COMMIT_COMMAND,
    MAX_ENT_CHAIN_BYTES, MAX_ENT_KEY_BYTES, MAX_PASSPHRASE_BYTES, MAX_SSID_BYTES, MAX_URL_BYTES,
    MAX_WRITE_BYTES, MIN_PASSPHRASE_BYTES, MODE_WPA2, MODE_WPA2_ENTERPRISE, MODE_WPA3,
    MODE_WPA3_ENTERPRISE, PSK_HEX_BYTES,
};
use crate::enterprise::{validate_chain, validate_identity, validate_key, validate_key_passphrase};
use crate::keystore::{KeyProtection, key_store_allows};
use crate::pem::{is_pem_text_byte, normalize_pem, normalize_pem_secret, split_first_block};
use crate::secret::{SecretBytes, SecretString};
use crate::telemetry::redact_url;
use crate::vault::{
    KeyDecryption, KeyVault, NullVault, VaultError, begin_key_decryption, parse_record,
    seal_decrypted_key,
};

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
    /// The vault-held key-encryption key (enterprise modes). It is created by `kek-init`, never
    /// staged as text: it only appears in the list of what is still missing.
    Kek,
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
            Self::Kek => "key-encryption key",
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
            Self::Kek => "kek",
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
    /// Contract / storage spelling.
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
    /// The device cannot protect an enterprise private key at the level this build requires.
    KeyStoreInsufficient,
    /// A key-encryption key already exists (`kek-init` was sent twice, or a stale one was found).
    KekExists,
    /// The vault is unavailable or failed.
    Vault,
    /// The key carries a public point that is not the one in the leaf certificate.
    KeyCertMismatch,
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
            Self::KeyStoreInsufficient => "keystore",
            Self::KekExists => "kek-exists",
            Self::Vault => "vault",
            Self::KeyCertMismatch => "key-cert-mismatch",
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
            Self::KeyStoreInsufficient => ATT_APP_KEYSTORE_INSUFFICIENT,
            Self::KekExists => ATT_APP_KEK_EXISTS,
            Self::Vault => ATT_APP_VAULT,
            Self::KeyCertMismatch => ATT_APP_KEY_CERT_MISMATCH,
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
            Self::IdentityInvalid => {
                "EAP identity must be 1-64 printable ASCII characters, no spaces"
            }
            Self::PemFormat => {
                "not plain PEM text (printable ASCII, RFC 7468 armour, canonical base64)"
            }
            Self::ChainTooLarge => "certificate chain too large",
            Self::KeyTooLarge => "private key too large",
            Self::ChainTooShort => {
                "the chain needs the leaf certificate and at least one issuing CA"
            }
            Self::ChainInvalid => "a certificate in the chain is not well-formed",
            Self::ChainOrder => "the chain must be leaf first, each certificate issued by the next",
            Self::CertNotP384 => "every certificate must carry an EC P-384 public key",
            Self::CertSignature => "every certificate must be signed with ECDSA and SHA-384",
            Self::KeyInvalid => "the key must be one PKCS#8 ENCRYPTED PRIVATE KEY PEM block",
            Self::KeyProtection => {
                "the key must use PBES2 with PBKDF2 (HMAC-SHA-384 or -512) and AES-256-CBC"
            }
            Self::KeyPassphrase => {
                "key passphrase must be 8-128 printable ASCII characters and must decrypt the key"
            }
            Self::CredentialMix => {
                "enterprise credentials and a Wi-Fi passphrase must not be staged together"
            }
            Self::KeyStoreInsufficient => {
                "this device cannot protect an enterprise private key at the level this build requires"
            }
            Self::KekExists => "a key-encryption key already exists for this connection",
            Self::Vault => "the vault is unavailable or failed",
            Self::KeyCertMismatch => {
                "the key carries a public point that is not the one in the leaf certificate"
            }
        };
        f.write_str(message)
    }
}

impl core::error::Error for ConfigError {}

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

/// The EAP-TLS credentials of an enterprise configuration (REQ-ENT-003, REQ-VAULT-003). The private
/// key is **not** here and neither is its passphrase: `sealed_key` is the vault record, an
/// AES-256-GCM ciphertext that only the vault-held KEK can open (REQ-VAULT-005). Everything in this
/// value is public or encrypted, so it needs no scrubbing and its `Debug` can show sizes.
#[derive(Clone, PartialEq, Eq)]
pub struct EnterpriseCredentials {
    pub identity: String,
    /// Normalised PEM chain: the client (leaf) certificate first, then the issuing CAs.
    pub chain_pem: String,
    /// The vault record holding the sealed PKCS#8 DER of the private key.
    pub sealed_key: Vec<u8>,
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

impl fmt::Debug for EnterpriseCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnterpriseCredentials")
            .field("identity", &self.identity)
            .field("chain_bytes", &self.chain_pem.len())
            .field("sealed_key_bytes", &self.sealed_key.len())
            .finish()
    }
}

/// The complete, validated configuration. Its `Debug` output never contains the
/// passphrase and reduces the URL to scheme and host (REQ-SEC-001). The passphrase is a
/// [`SecretString`] and is overwritten when the value is dropped. In an enterprise mode `password`
/// is empty and `enterprise` is set; in a personal mode it is the other way round.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceConfig {
    pub ssid: String,
    pub password: SecretString,
    pub mode: WifiMode,
    pub telemetry_url: String,
    pub enterprise: Option<EnterpriseCredentials>,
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

/// Borrowed enterprise values on their way into [`build_config`]: what is public or encrypted.
struct EnterpriseInput<'a> {
    identity: &'a str,
    chain_pem: &'a str,
    sealed_key: &'a [u8],
}

/// Validate a complete configuration (used by commit and by loading from the store).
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
        if input.identity.is_empty() || input.chain_pem.is_empty() || input.sealed_key.is_empty() {
            return Err(ConfigError::Incomplete);
        }
        validate_identity(input.identity)?;
        let chain_pem = normalize_pem(input.chain_pem);
        validate_chain(&chain_pem)?;
        parse_record(input.sealed_key).map_err(|_| ConfigError::KeyInvalid)?;
        Some(EnterpriseCredentials {
            identity: input.identity.to_string(),
            chain_pem,
            sealed_key: input.sealed_key.to_vec(),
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
        password: SecretString::from_text(password),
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

/// Values written over BLE and not yet committed. The secrets are [`SecretString`]s, so they are
/// scrubbed whenever a slot is replaced, cleared or dropped, on every path (REQ-RAII-001).
#[derive(Clone, Default, PartialEq, Eq)]
struct Staged {
    ssid: Option<String>,
    password: Option<SecretString>,
    mode: Option<WifiMode>,
    telemetry_url: Option<String>,
    identity: Option<String>,
    chain_pem: Option<String>,
    key_pem: Option<SecretString>,
    key_passphrase: Option<SecretString>,
}

impl Staged {
    fn has_enterprise_values(&self) -> bool {
        self.identity.is_some()
            || self.chain_pem.is_some()
            || self.key_pem.is_some()
            || self.key_passphrase.is_some()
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
    /// The vault record of the sealed enterprise key (REQ-VAULT-003).
    pub sealed_key: Option<&'a [u8]>,
    /// What the device's key store really provides (REQ-KEY-001). A committed enterprise
    /// configuration is only trusted when this meets the build's requirement.
    pub key_protection: KeyProtection,
    /// The vault can still open the sealed key (REQ-VAULT-005): a TEE (0.8.0) still held the KEK, the
    /// hardware vault (0.9.0) has its root key and its handle. A committed enterprise configuration whose KEK
    /// is gone cannot be opened and is faulted.
    pub kek_present: bool,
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
    key_protection: KeyProtection,
    /// A KEK was created for the current connection and has not been used yet (REQ-VAULT-001).
    kek_ready: bool,
    /// Counts every change to what is staged (a write, a clear, a wipe). A commit that was prepared
    /// earlier (its key decrypted in slices) is refused when this has moved (REQ-EMB-002).
    generation: u32,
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
            .field(
                "staged_chain_bytes",
                &self.staged.chain_pem.as_ref().map(String::len),
            )
            .field(
                "staged_key_bytes",
                &self.staged.key_pem.as_ref().map(SecretString::len),
            )
            .field("key_protection", &self.key_protection)
            .field("kek_ready", &self.kek_ready)
            .field(
                "staged_key_passphrase",
                &self.staged.key_passphrase.is_some(),
            )
            .field("committed", &self.committed)
            .finish()
    }
}

fn non_empty(value: String) -> Option<String> {
    if value.is_empty() { None } else { Some(value) }
}

fn set_secret_slot(slot: &mut Option<SecretString>, value: Option<SecretString>) -> UpdateOutcome {
    if *slot == value {
        UpdateOutcome::Unchanged
    } else {
        *slot = value;
        UpdateOutcome::Changed
    }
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

/// [`append_chunk`] for a secret: the buffer is reserved once, at its maximum size, so a chunked
/// upload never reallocates (a reallocation would leave an unscrubbed copy in the heap).
fn append_secret_chunk(
    slot: &mut Option<SecretString>,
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
    let current = slot.as_ref().map_or(0, SecretString::len);
    if current + chunk.len() > max_bytes {
        return Err(too_large);
    }
    slot.get_or_insert_with(SecretString::new)
        .append_within(chunk, max_bytes)
        .map_err(|_| too_large)?;
    Ok(UpdateOutcome::Changed)
}

impl Provisioning {
    /// First-use state: nothing committed, nothing staged, and no key store (the weakest level).
    /// Enterprise credentials are refused until [`Provisioning::with_key_protection`] says the
    /// device can protect them (REQ-KEY-001).
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: ProvisioningState::Unprovisioned,
            staged: Staged::default(),
            committed: None,
            key_protection: KeyProtection::None,
            kek_ready: false,
            generation: 0,
        }
    }

    /// First-use state on a device whose key store provides `key_protection` (REQ-KEY-001).
    #[must_use]
    pub fn with_key_protection(key_protection: KeyProtection) -> Self {
        Self {
            key_protection,
            ..Self::new()
        }
    }

    /// What the device's key store provides, as measured at boot.
    #[must_use]
    pub const fn key_protection(&self) -> KeyProtection {
        self.key_protection
    }

    /// REQ-KEY-001: enterprise material is accepted only when the key store meets the build's
    /// requirement.
    fn ensure_key_store(&self) -> Result<(), ConfigError> {
        if key_store_allows(self.key_protection) {
            Ok(())
        } else {
            Err(ConfigError::KeyStoreInsufficient)
        }
    }

    /// REQ-PROV-006: build the state from what was read back from the store (personal configurations).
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

    /// REQ-PROV-006: build the state from what was read back from the store.
    ///
    /// - no commit marker: `Unprovisioned`; stray values (an interrupted commit, or data from
    ///   firmware older than 0.4.0) are ignored and later overwritten;
    /// - marker and valid values: `Locked`;
    /// - marker but missing or invalid values: `Faulted` (nothing may be written).
    #[must_use]
    pub fn from_stored_values(values: &StoredValues<'_>) -> Self {
        let mut provisioning = if values.done {
            match Self::build_stored(values) {
                Some(config) => Self {
                    state: ProvisioningState::Locked,
                    staged: Staged::default(),
                    committed: Some(config),
                    key_protection: KeyProtection::None,
                    kek_ready: false,
                    generation: 0,
                },
                None => Self {
                    state: ProvisioningState::Faulted,
                    staged: Staged::default(),
                    committed: None,
                    key_protection: KeyProtection::None,
                    kek_ready: false,
                    generation: 0,
                },
            }
        } else {
            Self::new()
        };
        provisioning.key_protection = values.key_protection;
        provisioning
    }

    fn build_stored(values: &StoredValues<'_>) -> Option<DeviceConfig> {
        let ssid = normalize_ssid(values.ssid?);
        let mode = WifiMode::parse(values.mode?)?;
        let url = normalize_telemetry_url(values.telemetry_url?);
        let trim = ['\r', '\n'];
        if mode.is_enterprise() {
            // A device that lost its key store (or never had the required one), or whose KEK is gone,
            // must not use a stored enterprise key: fail closed (REQ-KEY-001, REQ-VAULT-005).
            if !key_store_allows(values.key_protection) || !values.kek_present {
                return None;
            }
            let password = SecretString::from_text_trim_end(values.password.unwrap_or(""), &trim);
            let identity = normalize_identity(values.identity?);
            let input = EnterpriseInput {
                identity: &identity,
                chain_pem: values.chain_pem?,
                sealed_key: values.sealed_key?,
            };
            build_config(&ssid, password.expose(), mode, &url, Some(input)).ok()
        } else {
            if values.identity.is_some()
                || values.chain_pem.is_some()
                || values.sealed_key.is_some()
            {
                return None;
            }
            let password = SecretString::from_text_trim_end(values.password?, &trim);
            build_config(&ssid, password.expose(), mode, &url, None).ok()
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
            if !self.kek_ready {
                missing.push(ConfigField::Kek);
            }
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
        self.bump();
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

    /// REQ-RAII-006: clear the secret of the committed configuration (the personal Wi-Fi passphrase)
    /// once the Wi-Fi session owns its own copy, so the shared state does not keep a second copy in
    /// RAM for the life of the device. An enterprise configuration has nothing secret to release: its
    /// key exists in RAM only while a session is being started (REQ-VAULT-005). The rest of the
    /// configuration stays and the state stays `Locked`. Returns true when something was cleared;
    /// calling it again returns false.
    pub fn release_secrets(&mut self) -> bool {
        let Some(config) = self.committed.as_mut() else {
            return false;
        };
        if config.password.is_empty() {
            return false;
        }
        config.password.clear();
        true
    }

    /// REQ-SEC-013: factory reset of the in-memory state. Drops the committed configuration and
    /// everything staged (overwriting the passphrases) and returns to `Unprovisioned`. The caller
    /// erases storage first, while holding the same lock that serialises `commit`.
    pub fn wipe(&mut self) {
        self.committed = None;
        self.staged = Staged::default();
        self.state = ProvisioningState::Unprovisioned;
        self.kek_ready = false;
        self.bump();
    }

    const fn bump(&mut self) {
        self.generation = self.generation.wrapping_add(1);
    }

    /// The staging generation: it moves whenever what is staged changes.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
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
                let value = SecretString::from_text_trim_end(text, &['\r', '\n']);
                validate_passphrase(value.expose())?;
                set_secret_slot(&mut self.staged.password, Some(value))
            }
            ConfigField::Mode => {
                let mode = WifiMode::parse(text).ok_or(ConfigError::ModeInvalid)?;
                if mode.is_enterprise() {
                    self.ensure_key_store()?;
                }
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
                    self.ensure_key_store()?;
                    validate_identity(&value)?;
                }
                set_slot(&mut self.staged.identity, non_empty(value))
            }
            ConfigField::Chain => {
                if !text.is_empty() {
                    self.ensure_key_store()?;
                }
                append_chunk(
                    &mut self.staged.chain_pem,
                    text,
                    MAX_ENT_CHAIN_BYTES,
                    ConfigError::ChainTooLarge,
                )?
            }
            ConfigField::Key => {
                if !text.is_empty() {
                    self.ensure_key_store()?;
                }
                append_secret_chunk(
                    &mut self.staged.key_pem,
                    text,
                    MAX_ENT_KEY_BYTES,
                    ConfigError::KeyTooLarge,
                )?
            }
            ConfigField::KeyPassphrase => {
                let value = SecretString::from_text_trim_end(text, &['\r', '\n']);
                let slot_value = if value.is_empty() {
                    None
                } else {
                    self.ensure_key_store()?;
                    validate_key_passphrase(value.expose())?;
                    Some(value)
                };
                set_secret_slot(&mut self.staged.key_passphrase, slot_value)
            }
            // The KEK is created by `kek-init`, never staged; the GATT profile has no such write.
            ConfigField::Kek => return Err(ConfigError::Incomplete),
        };
        if outcome == UpdateOutcome::Changed {
            self.bump();
        }
        Ok(outcome)
    }

    /// REQ-VAULT-001: the vault makes a fresh KEK (`kek-init`). Allowed only while unprovisioned, on a
    /// device whose key store meets the requirement, and only once per connection: the KEK lives
    /// until the commit, a failed commit, the end of the connection or a personality reset
    /// ([`Provisioning::discard_kek`]), so an IV can never repeat under one KEK.
    ///
    /// # Errors
    /// `Locked` / `Faulted`, [`ConfigError::KeyStoreInsufficient`], [`ConfigError::KekExists`],
    /// [`ConfigError::Vault`].
    pub fn init_kek(&mut self, vault: &mut dyn KeyVault) -> Result<(), ConfigError> {
        self.ensure_writable()?;
        self.ensure_key_store()?;
        if self.kek_ready {
            return Err(ConfigError::KekExists);
        }
        match vault.generate_kek() {
            Ok(()) => {
                self.kek_ready = true;
                self.bump();
                Ok(())
            }
            Err(VaultError::KekExists) => {
                // A KEK of unknown history (an earlier connection, a crash): never reuse it.
                let _ = vault.clear_kek();
                Err(ConfigError::KekExists)
            }
            Err(_) => Err(ConfigError::Vault),
        }
    }

    /// True while a KEK created in this connection has not been used (REQ-VAULT-001).
    #[must_use]
    pub const fn kek_ready(&self) -> bool {
        self.kek_ready
    }

    /// REQ-VAULT-002: destroy the KEK of an unprovisioned device. Called when a BLE connection
    /// starts or ends, so a KEK never outlives the connection that created it. Returns true when
    /// one was destroyed. No effect once locked or faulted (the committed KEK must stay).
    pub fn discard_kek(&mut self, vault: &mut dyn KeyVault) -> bool {
        if self.state != ProvisioningState::Unprovisioned || !self.kek_ready {
            return false;
        }
        let _ = vault.clear_kek();
        self.kek_ready = false;
        self.bump();
        true
    }

    /// REQ-VAULT-005: at boot, make sure a committed enterprise key can really be opened. When it
    /// cannot (the KEK is gone, the record does not authenticate, the vault is unavailable) the
    /// device becomes `Faulted`: no writes, no Wi-Fi, a personality reset is the way out. Returns
    /// false in that case. Personal configurations and other states are not touched.
    pub fn verify_vault(&mut self, vault: &mut dyn KeyVault) -> bool {
        if self.state != ProvisioningState::Locked {
            return true;
        }
        let Some(enterprise) = self
            .committed
            .as_ref()
            .and_then(|config| config.enterprise.as_ref())
        else {
            return true;
        };
        if crate::vault::open_enterprise_key(vault, &enterprise.sealed_key).is_ok() {
            return true;
        }
        self.committed = None;
        self.state = ProvisioningState::Faulted;
        false
    }

    fn destroy_kek(&mut self, vault: &mut dyn KeyVault) {
        let _ = vault.clear_kek();
        self.kek_ready = false;
        self.bump();
    }

    /// Validate the staged values as a whole **without** touching the vault: everything that can be
    /// judged from the staged text. A wrong passphrase is only found by the commit, which decrypts
    /// the key (that costs seconds, so it is not repeated for every status update).
    ///
    /// # Errors
    /// [`ConfigError::Incomplete`] when a required value (or the KEK) is missing, the cross-field
    /// validation error otherwise, or `Locked` / `Faulted`.
    pub fn prepare_commit(&self) -> Result<(), ConfigError> {
        self.ensure_writable()?;
        let mode = self.staged_mode();
        if mode.is_enterprise() {
            self.ensure_key_store()?;
        }
        if self.credential_mix() {
            return Err(ConfigError::CredentialMix);
        }
        if mode.is_enterprise() {
            if !self.kek_ready {
                return Err(ConfigError::Incomplete);
            }
            self.validated_enterprise().map(|_| ())
        } else {
            self.validated_personal().map(|_| ())
        }
    }

    fn validated_personal(&self) -> Result<DeviceConfig, ConfigError> {
        let ssid = self.staged.ssid.as_deref().ok_or(ConfigError::Incomplete)?;
        let url = self
            .staged
            .telemetry_url
            .as_deref()
            .ok_or(ConfigError::Incomplete)?;
        let password = self
            .staged
            .password
            .as_ref()
            .map(SecretString::expose)
            .ok_or(ConfigError::Incomplete)?;
        build_config(ssid, password, self.staged_mode(), url, None)
    }

    /// Everything about an enterprise configuration that is checked without decrypting the key:
    /// the identity, the chain, the PEM envelope of the key (REQ-ENT-002) and the passphrase's form.
    fn validated_enterprise(&self) -> Result<EnterpriseDraft<'_>, ConfigError> {
        let ssid = self.staged.ssid.as_deref().ok_or(ConfigError::Incomplete)?;
        let url = self
            .staged
            .telemetry_url
            .as_deref()
            .ok_or(ConfigError::Incomplete)?;
        let identity = self
            .staged
            .identity
            .as_deref()
            .ok_or(ConfigError::Incomplete)?;
        let chain_raw = self
            .staged
            .chain_pem
            .as_deref()
            .ok_or(ConfigError::Incomplete)?;
        let key_raw = self
            .staged
            .key_pem
            .as_ref()
            .ok_or(ConfigError::Incomplete)?;
        let passphrase = self
            .staged
            .key_passphrase
            .as_ref()
            .ok_or(ConfigError::Incomplete)?;
        if ssid.is_empty() || url.is_empty() {
            return Err(ConfigError::Incomplete);
        }
        validate_ssid(ssid)?;
        validate_identity(identity)?;
        let chain_pem = normalize_pem(chain_raw);
        validate_chain(&chain_pem)?;
        let key_pem = normalize_pem_secret(key_raw.expose());
        validate_key(key_pem.expose())?;
        validate_key_passphrase(passphrase.expose())?;
        validate_telemetry_url(url)?;
        Ok(EnterpriseDraft {
            ssid,
            url,
            identity,
            chain_pem,
            key_pem,
            passphrase,
        })
    }

    /// REQ-PROV-008: validate, persist, then lock - in that order. Personal modes only: an enterprise
    /// commit needs the vault, see [`Provisioning::commit_with_vault`] (here it is refused with
    /// [`ConfigError::Vault`]).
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
        self.commit_with_vault(&mut NullVault, persist)
    }

    /// REQ-VAULT-002 to REQ-VAULT-004: [`Provisioning::commit`] for every mode, all at once: the
    /// staged key is decrypted with its passphrase (every PBKDF2 iteration without a break), checked
    /// and sealed once under the KEK, and only the record is persisted. Host tests and the lab build
    /// use this; the firmware uses [`Provisioning::begin_commit`] so that the Embassy executor gets a
    /// turn between slices of the decryption.
    ///
    /// The KEK is destroyed whenever it has been used and the commit still does not complete (a
    /// failed read-back, a failed persist): a retry needs a fresh `kek-init`, so the same KEK can
    /// never encrypt twice. A refusal before the vault is called (a wrong passphrase, a wrong curve)
    /// leaves the KEK and the staged values alone, so the client can correct and commit again.
    ///
    /// # Errors
    /// As [`Provisioning::commit`].
    pub fn commit_with_vault<E, F>(
        &mut self,
        vault: &mut dyn KeyVault,
        persist: F,
    ) -> Result<(), CommitError<E>>
    where
        F: FnOnce(&DeviceConfig) -> Result<(), E>,
    {
        let mut prepared = self.begin_commit().map_err(CommitError::Rejected)?;
        prepared.step(u32::MAX);
        self.commit_prepared(vault, prepared, persist)
    }

    /// REQ-EMB-001, REQ-EMB-002: the first stage of a commit that does not block the executor.
    /// Validates everything that can be judged from the staged text (as
    /// [`Provisioning::prepare_commit`]) and, for an enterprise mode, starts decrypting the staged
    /// key. The caller runs [`PreparedCommit::step`] with a yield between calls and then
    /// [`Provisioning::commit_prepared`]. Nothing is changed here: a prepared commit that is dropped
    /// (a reset, a disconnect) leaves the state exactly as it was.
    ///
    /// # Errors
    /// The errors of [`Provisioning::prepare_commit`], and `KeyInvalid` / `KeyProtection` for a key
    /// that is not protected as the policy requires.
    pub fn begin_commit(&self) -> Result<PreparedCommit, ConfigError> {
        self.prepare_commit()?;
        let decryption = if self.staged_mode().is_enterprise() {
            let draft = self.validated_enterprise()?;
            Some(begin_key_decryption(
                draft.key_pem.expose(),
                draft.passphrase.expose(),
            )?)
        } else {
            None
        };
        Ok(PreparedCommit {
            generation: self.generation,
            decryption,
        })
    }

    /// REQ-EMB-002: the last stage of a commit that was prepared with [`Provisioning::begin_commit`]:
    /// finish the decryption, check that nothing was staged, cleared or wiped meanwhile (otherwise the
    /// decrypted key could belong to values that are no longer there), validate again, seal, persist
    /// and lock, exactly as [`Provisioning::commit_with_vault`].
    ///
    /// # Errors
    /// As [`Provisioning::commit`]; `Incomplete` when the staging moved or the decryption is not done.
    pub fn commit_prepared<E, F>(
        &mut self,
        vault: &mut dyn KeyVault,
        prepared: PreparedCommit,
        persist: F,
    ) -> Result<(), CommitError<E>>
    where
        F: FnOnce(&DeviceConfig) -> Result<(), E>,
    {
        if prepared.generation != self.generation {
            return Err(CommitError::Rejected(ConfigError::Incomplete));
        }
        let der = prepared.finish().map_err(CommitError::Rejected)?;
        self.prepare_commit().map_err(CommitError::Rejected)?;
        let config = if self.staged_mode().is_enterprise() {
            let der = der.ok_or(CommitError::Rejected(ConfigError::Incomplete))?;
            let sealed = {
                let draft = self.validated_enterprise().map_err(CommitError::Rejected)?;
                // The borrows of the draft end with this statement; its key and passphrase copies
                // are scrubbed when it is dropped at the end of the block.
                let outcome = seal_decrypted_key(vault, &draft.chain_pem, &der);
                outcome.map(|record| {
                    (
                        draft.ssid.to_string(),
                        draft.url.to_string(),
                        draft.identity.to_string(),
                        draft.chain_pem.clone(),
                        record,
                    )
                })
            };
            match sealed {
                Ok((ssid, url, identity, chain_pem, record)) => build_config(
                    &ssid,
                    "",
                    self.staged_mode(),
                    &url,
                    Some(EnterpriseInput {
                        identity: &identity,
                        chain_pem: &chain_pem,
                        sealed_key: &record,
                    }),
                )
                .map_err(CommitError::Rejected)?,
                Err(failure) => {
                    if failure.kek_consumed {
                        self.destroy_kek(vault);
                    }
                    return Err(CommitError::Rejected(failure.error));
                }
            }
        } else {
            self.validated_personal().map_err(CommitError::Rejected)?
        };
        if let Err(error) = persist(&config) {
            if config.enterprise.is_some() {
                self.destroy_kek(vault);
            }
            return Err(CommitError::Persist(error));
        }
        self.committed = Some(config);
        self.state = ProvisioningState::Locked;
        self.staged = Staged::default();
        self.bump();
        Ok(())
    }
}

/// A commit in progress: what [`Provisioning::begin_commit`] returns (REQ-EMB-001, REQ-EMB-002).
/// For a personal mode there is nothing to compute; for an enterprise mode it owns the stepped
/// decryption of the uploaded key. Dropping it abandons the work and scrubs its state.
pub struct PreparedCommit {
    generation: u32,
    decryption: Option<KeyDecryption>,
}

impl PreparedCommit {
    /// Run at most `max_iterations` more PBKDF2 iterations. Returns true when the commit is ready for
    /// [`Provisioning::commit_prepared`] (always true for a personal mode).
    pub fn step(&mut self, max_iterations: u32) -> bool {
        match self.decryption.as_mut() {
            Some(decryption) => decryption.step(max_iterations),
            None => true,
        }
    }

    /// PBKDF2 iterations still to run (0 for a personal mode).
    #[must_use]
    pub const fn remaining_iterations(&self) -> u32 {
        match &self.decryption {
            Some(decryption) => decryption.remaining_iterations(),
            None => 0,
        }
    }

    /// True for an enterprise commit.
    #[must_use]
    pub const fn is_enterprise(&self) -> bool {
        self.decryption.is_some()
    }

    fn finish(self) -> Result<Option<SecretBytes>, ConfigError> {
        match self.decryption {
            None => Ok(None),
            Some(decryption) => {
                if decryption.remaining_iterations() != 0 {
                    return Err(ConfigError::Incomplete);
                }
                decryption.finish().map(Some)
            }
        }
    }
}

/// The enterprise values of a commit that have passed every check that does not need the vault.
struct EnterpriseDraft<'a> {
    ssid: &'a str,
    url: &'a str,
    identity: &'a str,
    chain_pem: String,
    key_pem: SecretString,
    passphrase: &'a SecretString,
}
