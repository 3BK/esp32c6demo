//! A minimal DER reader: just enough to check the algorithms and the linkage of X.509
//! certificates and the protection of an encrypted PKCS#8 key (REQ-ENT-001, REQ-ENT-002).
//!
//! It does not verify signatures, validity periods or extensions, and it does not decrypt
//! anything. It only answers "which algorithms does this structure claim to use", on untrusted
//! input, without panicking: every function returns `None` for anything it cannot parse.

/// OBJECT IDENTIFIER contents (the bytes after the tag and length).
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_SECP384R1: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const OID_ECDSA_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA224: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x08];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];

const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_SEQUENCE: u8 = 0x30;
/// `[0] EXPLICIT`: the certificate version.
const TAG_VERSION: u8 = 0xa0;

struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
}

/// Read one tag-length-value from the front of `input`. Returns it and the remaining bytes.
/// Single-byte tags and definite, minimal lengths of up to three bytes only.
fn read_tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 3 || rest.len() < count {
            return None;
        }
        let (length_bytes, rest) = rest.split_at(count);
        if count > 1 && length_bytes.first() == Some(&0) {
            return None;
        }
        let mut length = 0usize;
        for &byte in length_bytes {
            length = (length << 8) | usize::from(byte);
        }
        if length < 0x80 {
            return None;
        }
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (value, remaining) = rest.split_at(length);
    Some((Tlv { tag, value }, remaining))
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    fn next(&mut self) -> Option<Tlv<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let (tlv, remaining) = read_tlv(self.rest)?;
        self.rest = remaining;
        Some(tlv)
    }

    fn expect(&mut self, tag: u8) -> Option<Tlv<'a>> {
        let tlv = self.next()?;
        if tlv.tag == tag { Some(tlv) } else { None }
    }

    const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }
}

/// The public key type a certificate carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicKeyKind {
    /// `id-ecPublicKey` on the named curve secp384r1 (NIST P-384).
    EcP384,
    /// An EC key on another curve, or with explicit parameters.
    EcOther,
    /// RSA, EdDSA, anything else.
    Other,
}

/// The algorithm a certificate was signed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureKind {
    EcdsaSha384,
    Other,
}

/// What [`summarize_certificate`] learned. `issuer` and `subject` are the DER contents of the
/// two Name fields, for comparing neighbouring certificates of a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertSummary<'a> {
    pub key: PublicKeyKind,
    pub signature: SignatureKind,
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
}

/// Summarise a DER X.509 certificate. `None` when it is not a well-formed certificate (including
/// the case where the inner and outer signature algorithm fields differ, RFC 5280 4.1.1.2).
#[must_use]
pub fn summarize_certificate(der: &[u8]) -> Option<CertSummary<'_>> {
    let (certificate, trailing) = read_tlv(der)?;
    if !trailing.is_empty() || certificate.tag != TAG_SEQUENCE {
        return None;
    }
    let mut outer = Reader::new(certificate.value);
    let tbs = outer.expect(TAG_SEQUENCE)?;
    let outer_algorithm = outer.expect(TAG_SEQUENCE)?;
    let _signature_value = outer.expect(TAG_BIT_STRING)?;
    if !outer.is_empty() {
        return None;
    }

    let mut fields = Reader::new(tbs.value);
    let first = fields.next()?;
    if first.tag == TAG_VERSION {
        fields.expect(TAG_INTEGER)?;
    } else if first.tag != TAG_INTEGER {
        return None;
    }
    let inner_algorithm = fields.expect(TAG_SEQUENCE)?;
    let issuer = fields.expect(TAG_SEQUENCE)?;
    let _validity = fields.expect(TAG_SEQUENCE)?;
    let subject = fields.expect(TAG_SEQUENCE)?;
    let spki = fields.expect(TAG_SEQUENCE)?;
    if inner_algorithm.value != outer_algorithm.value {
        return None;
    }

    let mut algorithm = Reader::new(outer_algorithm.value);
    let signature_oid = algorithm.expect(TAG_OID)?;
    let signature = if signature_oid.value == OID_ECDSA_SHA384 {
        SignatureKind::EcdsaSha384
    } else {
        SignatureKind::Other
    };

    let mut key_info = Reader::new(spki.value);
    let key_algorithm = key_info.expect(TAG_SEQUENCE)?;
    let _key_bits = key_info.expect(TAG_BIT_STRING)?;
    if !key_info.is_empty() {
        return None;
    }
    let mut key_parameters = Reader::new(key_algorithm.value);
    let key_oid = key_parameters.expect(TAG_OID)?;
    let key = if key_oid.value == OID_EC_PUBLIC_KEY {
        match key_parameters.next() {
            Some(curve) if curve.tag == TAG_OID && curve.value == OID_SECP384R1 => {
                PublicKeyKind::EcP384
            }
            _ => PublicKeyKind::EcOther,
        }
    } else {
        PublicKeyKind::Other
    };

    Some(CertSummary {
        key,
        signature,
        issuer: issuer.value,
        subject: subject.value,
    })
}

/// The pseudo-random function PBKDF2 uses (RFC 8018).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prf {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Other,
}

/// How an encrypted PKCS#8 key is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyProtection {
    /// Not PBES2 (for example the legacy PKCS#12 schemes).
    NotPbes2,
    /// PBES2 with a key derivation function other than PBKDF2.
    NotPbkdf2,
    Pbes2 {
        prf: Prf,
        iterations: u32,
        aes256_cbc: bool,
    },
}

fn small_unsigned(bytes: &[u8]) -> Option<u32> {
    let bytes = match bytes.split_first() {
        Some((&0, rest)) if !rest.is_empty() => rest,
        _ => bytes,
    };
    if bytes.is_empty() || bytes.len() > 4 || bytes.first().is_some_and(|byte| byte & 0x80 != 0) {
        return None;
    }
    let mut value = 0u32;
    for &byte in bytes {
        value = (value << 8) | u32::from(byte);
    }
    Some(value)
}

fn prf_from_oid(oid: &[u8]) -> Prf {
    if oid == OID_HMAC_SHA1 {
        Prf::Sha1
    } else if oid == OID_HMAC_SHA224 {
        Prf::Sha224
    } else if oid == OID_HMAC_SHA256 {
        Prf::Sha256
    } else if oid == OID_HMAC_SHA384 {
        Prf::Sha384
    } else if oid == OID_HMAC_SHA512 {
        Prf::Sha512
    } else {
        Prf::Other
    }
}

/// Summarise a DER `EncryptedPrivateKeyInfo` (PKCS#8). `None` when it is not one.
#[must_use]
pub fn summarize_encrypted_pkcs8(der: &[u8]) -> Option<KeyProtection> {
    let (info, trailing) = read_tlv(der)?;
    if !trailing.is_empty() || info.tag != TAG_SEQUENCE {
        return None;
    }
    let mut fields = Reader::new(info.value);
    let algorithm = fields.expect(TAG_SEQUENCE)?;
    let data = fields.expect(TAG_OCTET_STRING)?;
    if !fields.is_empty() || data.value.is_empty() {
        return None;
    }

    let mut scheme = Reader::new(algorithm.value);
    let scheme_oid = scheme.expect(TAG_OID)?;
    if scheme_oid.value != OID_PBES2 {
        return Some(KeyProtection::NotPbes2);
    }
    let parameters = scheme.expect(TAG_SEQUENCE)?;
    if !scheme.is_empty() {
        return None;
    }
    let mut pbes2 = Reader::new(parameters.value);
    let kdf = pbes2.expect(TAG_SEQUENCE)?;
    let cipher = pbes2.expect(TAG_SEQUENCE)?;
    if !pbes2.is_empty() {
        return None;
    }

    let mut kdf_fields = Reader::new(kdf.value);
    let kdf_oid = kdf_fields.expect(TAG_OID)?;
    if kdf_oid.value != OID_PBKDF2 {
        return Some(KeyProtection::NotPbkdf2);
    }
    let kdf_parameters = kdf_fields.expect(TAG_SEQUENCE)?;
    let mut pbkdf2 = Reader::new(kdf_parameters.value);
    let salt = pbkdf2.next()?;
    if salt.tag != TAG_OCTET_STRING {
        return None;
    }
    let iterations = small_unsigned(pbkdf2.expect(TAG_INTEGER)?.value)?;
    let mut prf = Prf::Sha1;
    let mut item = pbkdf2.next();
    if item.as_ref().is_some_and(|tlv| tlv.tag == TAG_INTEGER) {
        item = pbkdf2.next();
    }
    if let Some(prf_info) = item {
        if prf_info.tag != TAG_SEQUENCE {
            return None;
        }
        let mut prf_fields = Reader::new(prf_info.value);
        prf = prf_from_oid(prf_fields.expect(TAG_OID)?.value);
    }
    if !pbkdf2.is_empty() {
        return None;
    }

    let mut cipher_fields = Reader::new(cipher.value);
    let cipher_oid = cipher_fields.expect(TAG_OID)?;
    Some(KeyProtection::Pbes2 {
        prf,
        iterations,
        aes256_cbc: cipher_oid.value == OID_AES256_CBC,
    })
}
