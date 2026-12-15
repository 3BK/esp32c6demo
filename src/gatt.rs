//! Transport-neutral GATT profile of the provisioning service (REQ-GATT-001 to REQ-GATT-003).
//!
//! Every decision about a BLE write - is the link secure enough, is this characteristic writable,
//! is the device still open, is the value valid, which ATT error goes back to the client - is made
//! here, in plain Rust that is unit tested on the host. A BLE adapter (`src/fw/ble.rs` on top of
//! the `trouble-host` crate and the `esp-radio` BLE controller) only registers the
//! characteristics listed in [`Characteristic::ALL`] and forwards each write to [`handle_write`].
//! Replacing the BLE library therefore changes one adapter file, not the rules.

use crate::config::{
    CommitError, ConfigError, ConfigField, DeviceConfig, Provisioning, ProvisioningState,
    UpdateOutcome, is_commit_command,
};
use crate::contract::{
    ATT_APP_BAD_COMMAND, ATT_APP_PERSIST_FAILED, ATT_INSUFFICIENT_AUTHENTICATION,
    ATT_INSUFFICIENT_ENCRYPTION, ATT_WRITE_NOT_PERMITTED, CHAIN_CHAR_UUID, COMMIT_CHAR_UUID,
    IDENTITY_CHAR_UUID, KEK_CHAR_UUID, KEK_INIT_COMMAND, KEY_CHAR_UUID, KEY_PASS_CHAR_UUID,
    MIN_LINK_KEY_BYTES, MODE_CHAR_UUID, PASS_CHAR_UUID, SSID_CHAR_UUID, STATUS_CHAR_UUID,
    URL_CHAR_UUID,
};
use crate::vault::{KeyVault, NullVault};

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
    /// Command characteristic: `kek-init` makes the vault make the key-encryption key (REQ-VAULT-001).
    EnterpriseKek,
}

impl Characteristic {
    /// Registration order. Adapters register exactly these, no more.
    pub const ALL: [Self; 11] = [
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
        Self::EnterpriseKek,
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
            Self::EnterpriseKek => KEK_CHAR_UUID,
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
            Self::EnterpriseKek => "enterprise_kek",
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
            Self::Commit | Self::Status | Self::EnterpriseKek => None,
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
    /// The vault made a fresh key-encryption key (`kek-init`).
    KekCreated,
    Rejected(Rejection),
}

const fn reject(att: AttError, reason: RejectReason) -> WriteOutcome {
    WriteOutcome::Rejected(Rejection { att, reason })
}

/// Apply one write to `provisioning` with no vault: enterprise commits and `kek-init` are
/// refused with the vault error. See [`handle_write_with_vault`].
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
    handle_write_with_vault(
        provisioning,
        &mut NullVault,
        link,
        characteristic,
        data,
        persist,
    )
}

/// Apply one write to `provisioning`.
///
/// Checks, in order: link security, writability, device state (a locked or faulted device refuses
/// everything), then the command or value. `kek-init` asks `vault` for a fresh KEK; a commit seals an
/// enterprise key through it. `persist` is called only for a valid commit and must store the
/// configuration durably; if it fails the device stays unprovisioned (REQ-PROV-008).
pub fn handle_write_with_vault<E, F>(
    provisioning: &mut Provisioning,
    vault: &mut dyn KeyVault,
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
    if characteristic == Characteristic::EnterpriseKek {
        if data != KEK_INIT_COMMAND.as_bytes() {
            return reject(AttError::BAD_COMMAND, RejectReason::BadCommand);
        }
        return match provisioning.init_kek(vault) {
            Ok(()) => WriteOutcome::KekCreated,
            Err(error) => reject(AttError(error.att_code()), RejectReason::Config(error)),
        };
    }
    if characteristic == Characteristic::Commit {
        if !is_commit_command(data) {
            return reject(AttError::BAD_COMMAND, RejectReason::BadCommand);
        }
        return match provisioning.commit_with_vault(vault, persist) {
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

/// What the firmware should do with a write (REQ-EMB-003).
///
/// Almost every write is quick and is handed to [`handle_write_with_vault`]. A commit is not: for an
/// enterprise mode it decrypts the uploaded key, and that must happen in slices with a yield to the
/// Embassy executor between them, or the BLE host, the reset button and the watchdog supervisor are
/// starved. So the firmware asks for a plan first, and runs a [`WritePlan::Commit`] itself with
/// [`Provisioning::begin_commit`], [`crate::config::PreparedCommit::step`] and [`Provisioning::commit_prepared`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePlan {
    /// Quick: pass the write to [`handle_write_with_vault`] (staging, `kek-init`, a refusal).
    Immediate,
    /// A valid commit command on an open device, over a secure link: run the stepped commit.
    Commit,
    /// Refused before anything else was looked at; the same answer [`handle_write_with_vault`] gives.
    Reject(Rejection),
}

/// Decide how a write is to be handled. The checks and their order are those of
/// [`handle_write_with_vault`]: link security, writability, device state, then the commit command.
#[must_use]
pub fn plan_write(
    provisioning: &Provisioning,
    link: LinkSecurity,
    characteristic: Characteristic,
    data: &[u8],
) -> WritePlan {
    let refuse = |att, reason| WritePlan::Reject(Rejection { att, reason });
    if !link.is_secure() {
        let att = if link.encrypted {
            AttError::INSUFFICIENT_AUTHENTICATION
        } else {
            AttError::INSUFFICIENT_ENCRYPTION
        };
        return refuse(att, RejectReason::InsecureLink);
    }
    if !characteristic.is_writable() {
        return refuse(AttError::WRITE_NOT_PERMITTED, RejectReason::NotWritable);
    }
    match provisioning.state() {
        ProvisioningState::Unprovisioned => {}
        ProvisioningState::Locked => {
            return refuse(
                AttError(ConfigError::Locked.att_code()),
                RejectReason::Config(ConfigError::Locked),
            );
        }
        ProvisioningState::Faulted => {
            return refuse(
                AttError(ConfigError::Faulted.att_code()),
                RejectReason::Config(ConfigError::Faulted),
            );
        }
    }
    if characteristic == Characteristic::Commit {
        if !is_commit_command(data) {
            return refuse(AttError::BAD_COMMAND, RejectReason::BadCommand);
        }
        return WritePlan::Commit;
    }
    WritePlan::Immediate
}

/// The outcome of a stepped commit, as the profile reports it (the same mapping as a commit made
/// through [`handle_write_with_vault`]).
pub fn commit_outcome<E>(result: Result<(), CommitError<E>>) -> WriteOutcome {
    match result {
        Ok(()) => WriteOutcome::Committed,
        Err(CommitError::Rejected(error)) => config_rejection(error),
        Err(CommitError::Persist(_)) => {
            reject(AttError::PERSIST_FAILED, RejectReason::PersistFailed)
        }
    }
}

/// The outcome of a refusal by the configuration rules (for example from
/// [`Provisioning::begin_commit`]).
#[must_use]
pub const fn config_rejection(error: ConfigError) -> WriteOutcome {
    reject(AttError(error.att_code()), RejectReason::Config(error))
}

/// Largest legacy advertising or scan-response payload.
pub const ADV_PAYLOAD_MAX: usize = 31;
/// AD type "Flags" and the value: LE General Discoverable, BR/EDR not supported.
const AD_FLAGS: u8 = 0x01;
const FLAGS_LE_GENERAL_DISCOVERABLE_NO_BREDR: u8 = 0x06;
/// AD type "Complete List of 128-bit Service Class UUIDs".
const AD_COMPLETE_UUID128: u8 = 0x07;
/// AD type "Complete Local Name".
const AD_COMPLETE_NAME: u8 = 0x09;

/// The advertising payload (REQ-GATT-001): the flags and the provisioning service's 128-bit UUID, in the
/// little-endian order the air interface uses. 21 of the 31 bytes. The device name goes in the scan
/// response ([`encode_scan_response`]); both together did not fit one legacy payload (R21).
///
/// The firmware builds these bytes itself instead of through the BLE stack's advertisement types, so the
/// exact on-air content is fixed here and tested on the host.
#[must_use]
pub fn encode_advertisement(service_uuid_le: &[u8; 16]) -> ([u8; ADV_PAYLOAD_MAX], usize) {
    let mut out = [0u8; ADV_PAYLOAD_MAX];
    out[0] = 2;
    out[1] = AD_FLAGS;
    out[2] = FLAGS_LE_GENERAL_DISCOVERABLE_NO_BREDR;
    out[3] = 17;
    out[4] = AD_COMPLETE_UUID128;
    out[5..21].copy_from_slice(service_uuid_le);
    (out, 21)
}

/// The scan-response payload: the complete local name. `None` when the name is empty or does not fit
/// (at most 29 bytes).
#[must_use]
pub fn encode_scan_response(name: &str) -> Option<([u8; ADV_PAYLOAD_MAX], usize)> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > ADV_PAYLOAD_MAX - 2 {
        return None;
    }
    let mut out = [0u8; ADV_PAYLOAD_MAX];
    out[0] = u8::try_from(bytes.len() + 1).ok()?;
    out[1] = AD_COMPLETE_NAME;
    out[2..2 + bytes.len()].copy_from_slice(bytes);
    Some((out, bytes.len() + 2))
}

/// Parse a canonical UUID string (`8-4-4-4-12` hexadecimal digits) into the 16 bytes in the
/// little-endian order a BLE host stack stores 128-bit UUIDs in. Returns `None` for anything else.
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
