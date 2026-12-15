//! The vault: how the enterprise private key is sealed and opened (REQ-VAULT-001 to REQ-VAULT-007).
//!
//! ```text
//!  kek-init        the vault makes a fresh key-encryption key (KEK); it is never returned
//!                  (REQ-VAULT-001). With the hardware vault of 0.9.0 the KEK is
//!                  HMAC-SHA-256(eFuse key, label || handle) and the 256-bit handle comes from the
//!                  hardware RNG (`hmac_vault.rs`)
//!  commit          the device decrypts the uploaded PKCS#8 PEM with its passphrase (in slices, so the
//!                  Embassy executor is never blocked), converts it to DER, checks it, has the vault
//!                  encrypt the DER with AES-256-GCM under the KEK and a fresh 96-bit IV, once, and
//!                  stores   record = header | IV | ciphertext | tag
//!                  (REQ-VAULT-002, -003, -004). The passphrase, the PEM and the DER are scrubbed.
//!  every boot      the vault decrypts the record with the stored IV and the DER goes to the Wi-Fi
//!                  supplicant (REQ-VAULT-005)
//! ```
//!
//! The record format, the policy around the vault (one encryption per KEK, a KEK that lives for one
//! connection) and the flows live here, behind the [`KeyVault`] trait, so they run in unit tests
//! against a fake vault. The AES-256-GCM of the real backend is `hmac_vault.rs` (the RustCrypto
//! `aes-gcm` crate over a hardware root key); the hardware under it is in the firmware binary
//! (`src/fw/vault_hw.rs`) and has not been run on a board.
//!
//! Record layout (big endian): magic `E6KV` (4), version (1), suite (1; 1 = AES-256-GCM, 96-bit IV,
//! no associated data), IV (12), ciphertext length (2), ciphertext, tag (16). Plaintext: version (1),
//! DER length (2), PKCS#8 DER.
use alloc::vec::Vec;

use core::fmt;

use crate::config::ConfigError;
use crate::contract::{
    MAX_ENT_CERTIFICATES, MAX_SEALED_DER_BYTES, MAX_VAULT_RECORD_BYTES, VAULT_IV_BYTES,
    VAULT_RECORD_FIXED_BYTES, VAULT_TAG_BYTES,
};
use crate::der::{
    EcKeyError, ParsedPkcs8, parse_encrypted_pkcs8, parse_pkcs8_ec_key, summarize_certificate,
};
use crate::enterprise::ENCRYPTED_KEY_LABEL;
use crate::pbes2::{Pbes2Error, Pbes2Job, begin_decrypt};
use crate::pem::parse_blocks;
use crate::secret::SecretBytes;

/// First four bytes of a record.
pub const RECORD_MAGIC: [u8; 4] = *b"E6KV";
/// Record and plaintext format version.
pub const RECORD_VERSION: u8 = 1;
/// Cipher suite 1: AES-256-GCM, 96-bit IV, 128-bit tag, no associated data.
pub const RECORD_SUITE: u8 = 1;
const HEADER_BYTES: usize = 6;

/// Why the vault (or its stand-in) could not do what was asked. Never contains key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultError {
    /// No vault in this build or on this board (no hardware root key).
    Unavailable,
    /// A KEK already exists.
    KekExists,
    /// There is no KEK.
    KekMissing,
    /// The KEK has already encrypted once: it must not encrypt again.
    KekUsed,
    /// The ciphertext did not authenticate (wrong KEK, damaged record).
    Authentication,
    /// Any other failure of the vault.
    Failed,
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unavailable => "the vault is not available",
            Self::KekExists => "a key-encryption key already exists",
            Self::KekMissing => "there is no key-encryption key",
            Self::KekUsed => "the key-encryption key has already encrypted once",
            Self::Authentication => "the sealed key did not authenticate",
            Self::Failed => "the vault failed",
        })
    }
}

impl core::error::Error for VaultError {}

/// The result of one AES-256-GCM encryption inside the vault.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub iv: [u8; VAULT_IV_BYTES],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; VAULT_TAG_BYTES],
}

/// The services the firmware needs from the vault. There is deliberately **no** method that returns
/// the KEK.
pub trait KeyVault {
    /// Whether a KEK exists. `Err(Unavailable)` when there is no vault: this doubles as the probe
    /// that decides the key-store level at boot.
    ///
    /// # Errors
    /// [`VaultError`].
    fn kek_present(&mut self) -> Result<bool, VaultError>;

    /// Draw a fresh 256-bit KEK from the hardware RNG and keep it. Refuses when one exists.
    ///
    /// # Errors
    /// [`VaultError::KekExists`] when a KEK is already there, another [`VaultError`] otherwise.
    fn generate_kek(&mut self) -> Result<(), VaultError>;

    /// Destroy the KEK. Succeeds when there is none.
    ///
    /// # Errors
    /// [`VaultError`] when the vault could not destroy it.
    fn clear_kek(&mut self) -> Result<(), VaultError>;

    /// Encrypt `plaintext` once with AES-256-GCM under the KEK and a fresh IV. A second call under
    /// the same KEK must fail with [`VaultError::KekUsed`] (an IV must never repeat under a key).
    ///
    /// # Errors
    /// [`VaultError`].
    fn seal(&mut self, plaintext: &[u8]) -> Result<Sealed, VaultError>;

    /// Decrypt and authenticate with the KEK and the stored IV.
    ///
    /// # Errors
    /// [`VaultError::Authentication`] when the tag does not match, another [`VaultError`] otherwise.
    fn open(
        &mut self,
        iv: &[u8; VAULT_IV_BYTES],
        ciphertext: &[u8],
        tag: &[u8; VAULT_TAG_BYTES],
    ) -> Result<SecretBytes, VaultError>;
}

/// The vault of a build or board without a hardware root key: every service is unavailable, except that clearing
/// a KEK that cannot exist succeeds (so a personality reset is never blocked).
#[derive(Clone, Copy, Debug, Default)]
pub struct NullVault;

impl KeyVault for NullVault {
    fn kek_present(&mut self) -> Result<bool, VaultError> {
        Err(VaultError::Unavailable)
    }

    fn generate_kek(&mut self) -> Result<(), VaultError> {
        Err(VaultError::Unavailable)
    }

    fn clear_kek(&mut self) -> Result<(), VaultError> {
        Ok(())
    }

    fn seal(&mut self, _plaintext: &[u8]) -> Result<Sealed, VaultError> {
        Err(VaultError::Unavailable)
    }

    fn open(
        &mut self,
        _iv: &[u8; VAULT_IV_BYTES],
        _ciphertext: &[u8],
        _tag: &[u8; VAULT_TAG_BYTES],
    ) -> Result<SecretBytes, VaultError> {
        Err(VaultError::Unavailable)
    }
}

// --- Record -------------------------------------------------------------------------------------------

/// Why a stored record was refused. Structural only: authenticity is the vault's job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    TooShort,
    TooLarge,
    Magic,
    Version,
    Suite,
    Length,
}

/// A record split into its parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedRecord<'a> {
    pub iv: [u8; VAULT_IV_BYTES],
    pub ciphertext: &'a [u8],
    pub tag: [u8; VAULT_TAG_BYTES],
}

/// The record that is stored for `sealed`.
#[must_use]
pub fn build_record(sealed: &Sealed) -> Vec<u8> {
    let mut record = Vec::with_capacity(VAULT_RECORD_FIXED_BYTES + sealed.ciphertext.len());
    record.extend_from_slice(&RECORD_MAGIC);
    record.push(RECORD_VERSION);
    record.push(RECORD_SUITE);
    record.extend_from_slice(&sealed.iv);
    let length = u16::try_from(sealed.ciphertext.len()).unwrap_or(u16::MAX);
    record.extend_from_slice(&length.to_be_bytes());
    record.extend_from_slice(&sealed.ciphertext);
    record.extend_from_slice(&sealed.tag);
    record
}

/// Split `record` into IV, ciphertext and tag, checking magic, version, suite and every length.
///
/// # Errors
/// [`RecordError`].
pub fn parse_record(record: &[u8]) -> Result<ParsedRecord<'_>, RecordError> {
    // The smallest plaintext is the 3-byte header plus one DER byte.
    if record.len() < VAULT_RECORD_FIXED_BYTES + 4 {
        return Err(RecordError::TooShort);
    }
    if record.len() > MAX_VAULT_RECORD_BYTES {
        return Err(RecordError::TooLarge);
    }
    if record.get(..4) != Some(&RECORD_MAGIC[..]) {
        return Err(RecordError::Magic);
    }
    if record.get(4) != Some(&RECORD_VERSION) {
        return Err(RecordError::Version);
    }
    if record.get(5) != Some(&RECORD_SUITE) {
        return Err(RecordError::Suite);
    }
    let iv_end = HEADER_BYTES + VAULT_IV_BYTES;
    let length_end = iv_end + 2;
    let mut iv = [0u8; VAULT_IV_BYTES];
    iv.copy_from_slice(
        record
            .get(HEADER_BYTES..iv_end)
            .ok_or(RecordError::TooShort)?,
    );
    let length_bytes = record
        .get(iv_end..length_end)
        .ok_or(RecordError::TooShort)?;
    let length = usize::from(u16::from_be_bytes([length_bytes[0], length_bytes[1]]));
    if length < 4
        || length > MAX_SEALED_DER_BYTES + 3
        || record.len() != length_end + length + VAULT_TAG_BYTES
    {
        return Err(RecordError::Length);
    }
    let ciphertext = record
        .get(length_end..length_end + length)
        .ok_or(RecordError::Length)?;
    let mut tag = [0u8; VAULT_TAG_BYTES];
    tag.copy_from_slice(
        record
            .get(length_end + length..)
            .ok_or(RecordError::Length)?,
    );
    Ok(ParsedRecord {
        iv,
        ciphertext,
        tag,
    })
}

/// The plaintext the vault encrypts: version, DER length, DER.
fn encode_plaintext(der: &[u8]) -> Option<SecretBytes> {
    if der.is_empty() || der.len() > MAX_SEALED_DER_BYTES {
        return None;
    }
    let length = u16::try_from(der.len()).ok()?;
    let mut plaintext = SecretBytes::with_capacity(3 + der.len());
    plaintext.push_within_capacity(&[RECORD_VERSION]).ok()?;
    plaintext.push_within_capacity(&length.to_be_bytes()).ok()?;
    plaintext.push_within_capacity(der).ok()?;
    Some(plaintext)
}

/// The DER inside a decrypted plaintext, or `None` when the framing is wrong.
fn decode_plaintext(plaintext: &[u8]) -> Option<&[u8]> {
    let (&version, rest) = plaintext.split_first()?;
    if version != RECORD_VERSION {
        return None;
    }
    let (length_bytes, der) = rest.split_at_checked(2)?;
    let length = usize::from(u16::from_be_bytes([
        *length_bytes.first()?,
        *length_bytes.get(1)?,
    ]));
    if length == 0 || length > MAX_SEALED_DER_BYTES || der.len() != length {
        return None;
    }
    Some(der)
}

// --- Sealing (the commit) ----------------------------------------------------------------------------------

/// Why sealing failed, and whether the KEK has been used up by the attempt. When it has, the caller
/// must destroy the KEK: an IV must never repeat under one key (REQ-VAULT-002).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SealFailure {
    pub error: ConfigError,
    pub kek_consumed: bool,
}

const fn refused(error: ConfigError) -> SealFailure {
    SealFailure {
        error,
        kek_consumed: false,
    }
}

/// The public point of the first certificate of a normalised chain (97 bytes for a P-384 key).
fn leaf_public_point(chain_pem: &str) -> Option<Vec<u8>> {
    let blocks = parse_blocks(chain_pem, MAX_ENT_CERTIFICATES).ok()?;
    let first = blocks.first()?;
    let summary = summarize_certificate(&first.der)?;
    Some(summary.public_point.to_vec())
}

/// The uploaded key being decrypted, in slices (REQ-VAULT-004, REQ-EMB-001).
///
/// [`begin_key_decryption`] checks the PEM envelope and the PBES2 parameters against the policy and
/// starts the PBKDF2 stepper; [`KeyDecryption::step`] runs a bounded number of iterations and returns,
/// so the caller can yield to the executor between calls; [`KeyDecryption::finish`] derives the AES
/// key, decrypts, and checks that the result is a P-384 EC key. Dropping it at any point (a reset, a
/// disconnect) abandons the work and scrubs the state.
pub struct KeyDecryption {
    job: Pbes2Job,
}

fn map_pbes2(error: Pbes2Error) -> ConfigError {
    match error {
        Pbes2Error::Unsupported | Pbes2Error::Iterations => ConfigError::KeyProtection,
        Pbes2Error::Passphrase => ConfigError::KeyPassphrase,
    }
}

/// Start decrypting `key_pem` (a normalised `ENCRYPTED PRIVATE KEY` block) with `passphrase`.
///
/// # Errors
/// `KeyInvalid` when the PEM is not one encrypted PKCS#8 block, `KeyProtection` when it is not
/// protected as the policy requires.
pub fn begin_key_decryption(key_pem: &str, passphrase: &str) -> Result<KeyDecryption, ConfigError> {
    let blocks = parse_blocks(key_pem, 1).map_err(|_| ConfigError::KeyInvalid)?;
    let block = blocks.first().ok_or(ConfigError::KeyInvalid)?;
    if block.label != ENCRYPTED_KEY_LABEL {
        return Err(ConfigError::KeyInvalid);
    }
    let parameters = match parse_encrypted_pkcs8(&block.der) {
        Some(ParsedPkcs8::Pbes2(parameters)) => parameters,
        Some(_) => return Err(ConfigError::KeyProtection),
        None => return Err(ConfigError::KeyInvalid),
    };
    let job = begin_decrypt(&parameters, passphrase.as_bytes()).map_err(map_pbes2)?;
    Ok(KeyDecryption { job })
}

impl KeyDecryption {
    /// Run at most `max_iterations` more PBKDF2 iterations. Returns true when the key is derived.
    pub fn step(&mut self, max_iterations: u32) -> bool {
        self.job.step(max_iterations)
    }

    /// PBKDF2 iterations still to run.
    #[must_use]
    pub const fn remaining_iterations(&self) -> u32 {
        self.job.remaining_iterations()
    }

    /// Decrypt and check the key. Valid padding around something that is not an EC key means the
    /// passphrase was wrong; a well-formed key on another curve is `KeyInvalid`.
    ///
    /// # Errors
    /// `KeyPassphrase`, `KeyInvalid` or `KeyProtection`.
    pub fn finish(self) -> Result<SecretBytes, ConfigError> {
        let der = self.job.finish().map_err(map_pbes2)?;
        match parse_pkcs8_ec_key(der.as_slice()) {
            Ok(_) => Ok(der),
            Err(EcKeyError::Structure) => Err(ConfigError::KeyPassphrase),
            Err(EcKeyError::Curve) => Err(ConfigError::KeyInvalid),
        }
    }
}

/// REQ-VAULT-004, REQ-VAULT-002: seal an already decrypted PKCS#8 DER.
///
/// 1. when the key carries its public point, check that it is the one in the leaf certificate
///    (OpenSSL 3 writes PKCS#8 EC keys without the point; then the check is impossible and only the
///    off-device pre-flight script can make it, R-27);
/// 2. have the vault encrypt the DER once, then decrypt it again and compare (REQ-PROV-012 for the
///    vault): the record is only returned when the round trip is exact.
///
/// Nothing is stored here; the caller persists the record.
///
/// # Errors
/// [`SealFailure`]: the [`ConfigError`] for the client and whether the KEK was consumed.
pub fn seal_decrypted_key(
    vault: &mut dyn KeyVault,
    chain_pem: &str,
    der: &SecretBytes,
) -> Result<Vec<u8>, SealFailure> {
    let key = parse_pkcs8_ec_key(der.as_slice()).map_err(|error| {
        refused(match error {
            EcKeyError::Structure => ConfigError::KeyPassphrase,
            EcKeyError::Curve => ConfigError::KeyInvalid,
        })
    })?;
    if let Some(embedded) = key.public_point {
        let leaf = leaf_public_point(chain_pem).ok_or(refused(ConfigError::ChainInvalid))?;
        if leaf != embedded {
            return Err(refused(ConfigError::KeyCertMismatch));
        }
    }
    let plaintext = encode_plaintext(der.as_slice()).ok_or(refused(ConfigError::KeyInvalid))?;
    let sealed = vault
        .seal(plaintext.as_slice())
        .map_err(|error| SealFailure {
            error: match error {
                VaultError::KekMissing => ConfigError::Incomplete,
                _ => ConfigError::Vault,
            },
            // Unavailable and KekMissing happen before any encryption; anything else may have run it.
            kek_consumed: !matches!(error, VaultError::Unavailable | VaultError::KekMissing),
        })?;
    let consumed = |error: ConfigError| SealFailure {
        error,
        kek_consumed: true,
    };
    let round_trip = vault
        .open(&sealed.iv, &sealed.ciphertext, &sealed.tag)
        .map_err(|_| consumed(ConfigError::Vault))?;
    if !round_trip.matches(plaintext.as_slice()) {
        return Err(consumed(ConfigError::Vault));
    }
    Ok(build_record(&sealed))
}

/// REQ-VAULT-004, REQ-VAULT-002: turn the uploaded encrypted PEM key into a sealed record, all at
/// once: [`begin_key_decryption`], every step, [`KeyDecryption::finish`], [`seal_decrypted_key`].
/// Host tests and the lab build use this; the firmware runs the same stages with a yield between
/// the PBKDF2 slices (`Provisioning::begin_commit_decryption`).
///
/// # Errors
/// [`SealFailure`]: the [`ConfigError`] for the client and whether the KEK was consumed.
pub fn seal_enterprise_key(
    vault: &mut dyn KeyVault,
    chain_pem: &str,
    key_pem: &str,
    passphrase: &str,
) -> Result<Vec<u8>, SealFailure> {
    let mut job = begin_key_decryption(key_pem, passphrase).map_err(refused)?;
    job.step(u32::MAX);
    let der = job.finish().map_err(refused)?;
    seal_decrypted_key(vault, chain_pem, &der)
}

/// REQ-VAULT-005: open a stored record: the plain PKCS#8 DER for the supplicant. The caller scrubs
/// it (it is a [`SecretBytes`]) as soon as the supplicant has its own copy.
///
/// # Errors
/// [`VaultError::Failed`] for a record that is malformed or whose plaintext is not a P-384 key,
/// [`VaultError::Authentication`] when the vault refuses the tag, another [`VaultError`] otherwise.
pub fn open_enterprise_key(
    vault: &mut dyn KeyVault,
    record: &[u8],
) -> Result<SecretBytes, VaultError> {
    let parsed = parse_record(record).map_err(|_| VaultError::Failed)?;
    let plaintext = vault.open(&parsed.iv, parsed.ciphertext, &parsed.tag)?;
    let der = decode_plaintext(plaintext.as_slice()).ok_or(VaultError::Failed)?;
    parse_pkcs8_ec_key(der).map_err(|_| VaultError::Failed)?;
    Ok(SecretBytes::from_slice(der))
}
