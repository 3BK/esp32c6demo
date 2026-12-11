//! Transport-neutral GATT profile of the provisioning service (REQ-GATT-001 to REQ-GATT-003).
//!
//! Every decision about a BLE write - is the link secure enough, is this characteristic writable,
//! is the device still open, is the value valid, which ATT error goes back to the client - is made
//! here, in plain Rust that is unit tested on the host. A BLE adapter (`ble_wrapper.rs` on top of
//! `esp32-nimble`, `ble_idf.rs` on top of the raw ESP-IDF NimBLE host) only registers the
//! characteristics listed in [`Characteristic::ALL`] and forwards each write to [`handle_write`].
//! Replacing the BLE library therefore changes one adapter file, not the rules.

use crate::config::{
    CommitError, ConfigError, ConfigField, DeviceConfig, Provisioning, ProvisioningState,
    UpdateOutcome, is_commit_command,
};
use crate::contract::{
    ATT_APP_BAD_COMMAND, ATT_APP_PERSIST_FAILED, ATT_INSUFFICIENT_AUTHENTICATION,
    ATT_INSUFFICIENT_ENCRYPTION, ATT_WRITE_NOT_PERMITTED, CHAIN_CHAR_UUID, COMMIT_CHAR_UUID,
    IDENTITY_CHAR_UUID, KEY_CHAR_UUID, KEY_PASS_CHAR_UUID, MIN_LINK_KEY_BYTES, MODE_CHAR_UUID,
    PASS_CHAR_UUID, SSID_CHAR_UUID, STATUS_CHAR_UUID, URL_CHAR_UUID,
};

/// The characteristics of the provisioning service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Characteristic {
    Ssid,
    Passphrase,
    Mode,
    TelemetryUrl,
    Commit,
    Status,
    /// EAP outer identity (enterprise modes).
    Identity,
    /// PEM certificate chain, appended chunk by chunk (enterprise modes).
    EnterpriseChain,
    /// Encrypted PKCS#8 private key in PEM, appended chunk by chunk (enterprise modes).
    EnterpriseKey,
    /// Passphrase of the private key (enterprise modes).
    EnterpriseKeyPassphrase,
}

impl Characteristic {
    /// Registration order. Adapters register exactly these, no more.
    pub const ALL: [Self; 10] = [
        Self::Ssid,
        Self::Passphrase,
        Self::Mode,
        Self::TelemetryUrl,
        Self::Commit,
        Self::Status,
        Self::Identity,
        Self::EnterpriseChain,
        Self::EnterpriseKey,
        Self::EnterpriseKeyPassphrase,
    ];

    /// 128-bit UUID in canonical text form.
    #[must_use]
    pub const fn uuid(self) -> &'static str {
        match self {
            Self::Ssid => SSID_CHAR_UUID,
            Self::Passphrase => PASS_CHAR_UUID,
            Self::Mode => MODE_CHAR_UUID,
            Self::TelemetryUrl => URL_CHAR_UUID,
            Self::Commit => COMMIT_CHAR_UUID,
            Self::Status => STATUS_CHAR_UUID,
            Self::Identity => IDENTITY_CHAR_UUID,
            Self::EnterpriseChain => CHAIN_CHAR_UUID,
            Self::EnterpriseKey => KEY_CHAR_UUID,
            Self::EnterpriseKeyPassphrase => KEY_PASS_CHAR_UUID,
        }
    }

    /// Name used in `contracts/ble-provisioning-contract.json`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ssid => "wifi_ssid",
            Self::Passphrase => "wifi_password",
            Self::Mode => "wifi_mode",
            Self::TelemetryUrl => "telemetry_url",
            Self::Commit => "provisioning_commit",
            Self::Status => "wifi_status",
            Self::Identity => "wifi_identity",
            Self::EnterpriseChain => "enterprise_chain",
            Self::EnterpriseKey => "enterprise_key",
            Self::EnterpriseKeyPassphrase => "enterprise_key_passphrase",
        }
    }

    /// The configuration field a write stages, if any.
    #[must_use]
    pub const fn config_field(self) -> Option<ConfigField> {
        match self {
            Self::Ssid => Some(ConfigField::Ssid),
            Self::Passphrase => Some(ConfigField::Password),
            Self::Mode => Some(ConfigField::Mode),
            Self::TelemetryUrl => Some(ConfigField::TelemetryUrl),
            Self::Identity => Some(ConfigField::Identity),
            Self::EnterpriseChain => Some(ConfigField::Chain),
            Self::EnterpriseKey => Some(ConfigField::Key),
            Self::EnterpriseKeyPassphrase => Some(ConfigField::KeyPassphrase),
            Self::Commit | Self::Status => None,
        }
    }

    /// Everything except the status characteristic is write-only.
    #[must_use]
    pub const fn is_writable(self) -> bool {
        !matches!(self, Self::Status)
    }

    /// Only the status characteristic can be read; nothing that was written can be read back.
    #[must_use]
    pub const fn is_readable(self) -> bool {
        matches!(self, Self::Status)
    }

    /// Only the status characteristic notifies.
    #[must_use]
    pub const fn can_notify(self) -> bool {
        matches!(self, Self::Status)
    }
}

/// Security properties of the BLE link a write arrives on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkSecurity {
    pub encrypted: bool,
    pub authenticated: bool,
    /// Size of the link key in bytes (LE Secure Connections gives 16).
    pub key_size: u8,
}

impl LinkSecurity {
    /// An unencrypted, unauthenticated link (also the value to use when it cannot be determined).
    pub const NONE: Self = Self {
        encrypted: false,
        authenticated: false,
        key_size: 0,
    };

    /// REQ-SEC-011: configuration is accepted only over an encrypted, authenticated link with a
    /// key of at least 128 bits. The stack enforces this through attribute permissions as well;
    /// this check keeps the rule even if an adapter registers a characteristic with weaker flags.
    #[must_use]
    pub const fn is_secure(self) -> bool {
        self.encrypted && self.authenticated && self.key_size >= MIN_LINK_KEY_BYTES
    }
}

/// An ATT error code (Bluetooth Core Specification, Vol 3 Part F) returned to the BLE client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttError(pub u8);

impl AttError {
    pub const WRITE_NOT_PERMITTED: Self = Self(ATT_WRITE_NOT_PERMITTED);
    pub const INSUFFICIENT_AUTHENTICATION: Self = Self(ATT_INSUFFICIENT_AUTHENTICATION);
    pub const INSUFFICIENT_ENCRYPTION: Self = Self(ATT_INSUFFICIENT_ENCRYPTION);
    pub const BAD_COMMAND: Self = Self(ATT_APP_BAD_COMMAND);
    pub const PERSIST_FAILED: Self = Self(ATT_APP_PERSIST_FAILED);

    /// Numeric code for the stack.
    #[must_use]
    pub const fn code(self) -> u8 {
        self.0
    }
}

/// Why a write was rejected. Never contains a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    InsecureLink,
    NotWritable,
    Config(ConfigError),
    BadCommand,
    PersistFailed,
}

impl RejectReason {
    /// Short machine-readable name for logs.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::InsecureLink => "insecure-link",
            Self::NotWritable => "not-writable",
            Self::Config(error) => error.token(),
            Self::BadCommand => "bad-command",
            Self::PersistFailed => "persist-failed",
        }
    }
}

/// A rejected write: the ATT error for the client and the reason for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub att: AttError,
    pub reason: RejectReason,
}

/// What a write did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The value was staged in RAM (`changed` is false when it equalled the staged value).
    Staged {
        changed: bool,
    },
    /// The configuration was validated, persisted and locked.
    Committed,
    Rejected(Rejection),
}

const fn reject(att: AttError, reason: RejectReason) -> WriteOutcome {
    WriteOutcome::Rejected(Rejection { att, reason })
}

/// Apply one write to `provisioning`.
///
/// Checks, in order: link security, writability, device state (a locked or faulted device refuses
/// everything), then the command or value. `persist` is called only for a valid commit and must
/// store the configuration durably; if it fails the device stays unprovisioned (REQ-PROV-008).
pub fn handle_write<E, F>(
    provisioning: &mut Provisioning,
    link: LinkSecurity,
    characteristic: Characteristic,
    data: &[u8],
    persist: F,
) -> WriteOutcome
where
    F: FnOnce(&DeviceConfig) -> Result<(), E>,
{
    if !link.is_secure() {
        let att = if link.encrypted {
            AttError::INSUFFICIENT_AUTHENTICATION
        } else {
            AttError::INSUFFICIENT_ENCRYPTION
        };
        return reject(att, RejectReason::InsecureLink);
    }
    if !characteristic.is_writable() {
        return reject(AttError::WRITE_NOT_PERMITTED, RejectReason::NotWritable);
    }
    match provisioning.state() {
        ProvisioningState::Unprovisioned => {}
        ProvisioningState::Locked => {
            return reject(
                AttError(ConfigError::Locked.att_code()),
                RejectReason::Config(ConfigError::Locked),
            );
        }
        ProvisioningState::Faulted => {
            return reject(
                AttError(ConfigError::Faulted.att_code()),
                RejectReason::Config(ConfigError::Faulted),
            );
        }
    }

    if characteristic == Characteristic::Commit {
        if !is_commit_command(data) {
            return reject(AttError::BAD_COMMAND, RejectReason::BadCommand);
        }
        return match provisioning.commit(persist) {
            Ok(()) => WriteOutcome::Committed,
            Err(CommitError::Rejected(error)) => {
                reject(AttError(error.att_code()), RejectReason::Config(error))
            }
            Err(CommitError::Persist(_)) => {
                reject(AttError::PERSIST_FAILED, RejectReason::PersistFailed)
            }
        };
    }

    let Some(field) = characteristic.config_field() else {
        return reject(AttError::WRITE_NOT_PERMITTED, RejectReason::NotWritable);
    };
    match provisioning.stage(field, data) {
        Ok(outcome) => WriteOutcome::Staged {
            changed: outcome == UpdateOutcome::Changed,
        },
        Err(error) => reject(AttError(error.att_code()), RejectReason::Config(error)),
    }
}

/// Parse a canonical UUID string (`8-4-4-4-12` hexadecimal digits) into the 16 bytes in the
/// little-endian order the NimBLE host stores 128-bit UUIDs in. Returns `None` for anything else.
#[must_use]
pub fn parse_uuid128_le(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let mut digits = [0u8; 32];
    let mut count = 0usize;
    for (index, &byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return None;
            }
            continue;
        }
        digits[count] = char::from(byte).to_digit(16)? as u8;
        count += 1;
    }
    if count != 32 {
        return None;
    }
    let mut big_endian = [0u8; 16];
    for (slot, pair) in big_endian.iter_mut().zip(digits.chunks_exact(2)) {
        *slot = (pair[0] << 4) | pair[1];
    }
    big_endian.reverse();
    Some(big_endian)
}
