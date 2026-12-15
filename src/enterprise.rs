//! Validation of the enterprise (EAP-TLS) credentials: identity, certificate chain, encrypted
//! private key and its passphrase (REQ-ENT-001, REQ-ENT-002).
//!
//! What is checked is what can be checked without decrypting anything:
//!
//! - the chain is plain PEM, leaf first, every certificate carries an EC P-384 public key and was
//!   signed with ECDSA/SHA-384, and each certificate was issued by the next one;
//! - the key is a PKCS#8 `EncryptedPrivateKeyInfo` protected with PBES2 / PBKDF2 (HMAC-SHA-384 or
//!   HMAC-SHA-512) / AES-256-CBC.
//!
//! What is **not** checked, because it needs the passphrase and a crypto library: that the
//! passphrase is right and that the key belongs to the leaf certificate (see `docs/ENTERPRISE-WIFI.md`
//! and `scripts/check_enterprise_credentials.py`, which does that check off-device before upload).
use alloc::vec::Vec;

use crate::config::ConfigError;
use crate::contract::{
    MAX_ENT_CERTIFICATES, MAX_IDENTITY_BYTES, MAX_KEY_PASSPHRASE_BYTES, MAX_PBKDF2_ITERATIONS,
    MIN_ENT_CERTIFICATES, MIN_KEY_PASSPHRASE_BYTES, MIN_PBKDF2_ITERATIONS,
};
use crate::der::{
    Pkcs8Protection, Prf, PublicKeyKind, SignatureKind, summarize_certificate,
    summarize_encrypted_pkcs8,
};
use crate::pem::{PemError, parse_blocks};

/// PEM label of a certificate.
pub const CERTIFICATE_LABEL: &str = "CERTIFICATE";
/// PEM label of a PKCS#8 `EncryptedPrivateKeyInfo`.
pub const ENCRYPTED_KEY_LABEL: &str = "ENCRYPTED PRIVATE KEY";

/// REQ-PROV-013: the EAP outer identity, 1 to 64 printable ASCII characters without spaces.
///
/// # Errors
/// [`ConfigError::IdentityInvalid`].
pub fn validate_identity(identity: &str) -> Result<(), ConfigError> {
    if identity.is_empty()
        || identity.len() > MAX_IDENTITY_BYTES
        || !identity.bytes().all(|byte| byte.is_ascii_graphic())
    {
        Err(ConfigError::IdentityInvalid)
    } else {
        Ok(())
    }
}

/// REQ-ENT-002: the passphrase of the private key, 8 to 128 printable ASCII characters.
///
/// # Errors
/// [`ConfigError::KeyPassphrase`].
pub fn validate_key_passphrase(passphrase: &str) -> Result<(), ConfigError> {
    let length = passphrase.len();
    let printable = passphrase.bytes().all(|byte| (0x20..=0x7e).contains(&byte));
    if (MIN_KEY_PASSPHRASE_BYTES..=MAX_KEY_PASSPHRASE_BYTES).contains(&length) && printable {
        Ok(())
    } else {
        Err(ConfigError::KeyPassphrase)
    }
}

/// REQ-ENT-001: validate a normalised PEM certificate chain and return the number of certificates.
///
/// # Errors
/// - [`ConfigError::PemFormat`]: not plain PEM, or not only certificates;
/// - [`ConfigError::ChainTooLarge`]: more than the permitted number of certificates;
/// - [`ConfigError::ChainTooShort`]: fewer than two (the leaf needs an issuer as trust anchor);
/// - [`ConfigError::ChainInvalid`]: a certificate is not well-formed DER;
/// - [`ConfigError::CertNotP384`] / [`ConfigError::CertSignature`]: wrong key or signature algorithm;
/// - [`ConfigError::ChainOrder`]: a certificate was not issued by the next one.
pub fn validate_chain(pem: &str) -> Result<usize, ConfigError> {
    let blocks = parse_blocks(pem, MAX_ENT_CERTIFICATES).map_err(|error| match error {
        PemError::TooManyBlocks => ConfigError::ChainTooLarge,
        _ => ConfigError::PemFormat,
    })?;
    if blocks.iter().any(|block| block.label != CERTIFICATE_LABEL) {
        return Err(ConfigError::PemFormat);
    }
    if blocks.len() < MIN_ENT_CERTIFICATES {
        return Err(ConfigError::ChainTooShort);
    }
    let mut summaries = Vec::with_capacity(blocks.len());
    for block in &blocks {
        let summary = summarize_certificate(&block.der).ok_or(ConfigError::ChainInvalid)?;
        summaries.push(summary);
    }
    for summary in &summaries {
        if summary.key != PublicKeyKind::EcP384 {
            return Err(ConfigError::CertNotP384);
        }
        if summary.signature != SignatureKind::EcdsaSha384 {
            return Err(ConfigError::CertSignature);
        }
    }
    for pair in summaries.windows(2) {
        if let [certificate, issuer] = pair {
            if certificate.issuer != issuer.subject {
                return Err(ConfigError::ChainOrder);
            }
        }
    }
    Ok(blocks.len())
}

/// REQ-ENT-002: validate a normalised PEM private key: exactly one `ENCRYPTED PRIVATE KEY` block
/// protected with PBES2 / PBKDF2 (HMAC-SHA-384 or HMAC-SHA-512, 1000 to 20000 iterations, because the
/// device decrypts the key in software at the commit) / AES-256-CBC.
///
/// # Errors
/// [`ConfigError::KeyInvalid`] when it is not an encrypted PKCS#8 key at all,
/// [`ConfigError::KeyProtection`] when the protection is not the required one.
pub fn validate_key(pem: &str) -> Result<(), ConfigError> {
    let blocks = parse_blocks(pem, 1).map_err(|_| ConfigError::KeyInvalid)?;
    let Some(block) = blocks.first() else {
        return Err(ConfigError::KeyInvalid);
    };
    if block.label != ENCRYPTED_KEY_LABEL {
        return Err(ConfigError::KeyInvalid);
    }
    match summarize_encrypted_pkcs8(&block.der) {
        None => Err(ConfigError::KeyInvalid),
        Some(Pkcs8Protection::NotPbes2 | Pkcs8Protection::NotPbkdf2) => {
            Err(ConfigError::KeyProtection)
        }
        Some(Pkcs8Protection::Pbes2 {
            prf,
            iterations,
            aes256_cbc,
        }) => {
            let strong_prf = matches!(prf, Prf::Sha384 | Prf::Sha512);
            let in_range = (MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations);
            if aes256_cbc && strong_prf && in_range {
                Ok(())
            } else {
                Err(ConfigError::KeyProtection)
            }
        }
    }
}
