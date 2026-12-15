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
/// `[0] EXPLICIT`: the certificate version (also the optional `[0]` elements of a PKCS#8 key).
const TAG_VERSION: u8 = 0xa0;
/// `[1] EXPLICIT`: the public key inside an `ECPrivateKey`.
const TAG_PUBLIC_KEY: u8 = 0xa1;
/// A P-384 scalar and an uncompressed P-384 point.
const P384_SCALAR_BYTES: usize = 48;
const P384_POINT_BYTES: usize = 97;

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
/// two Name fields, for comparing neighbouring certificates of a chain. `public_point` is the
/// SubjectPublicKey bits without the unused-bits byte (for an EC key the 97-byte uncompressed point
/// `04 || X || Y`), empty when the BIT STRING is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertSummary<'a> {
    pub key: PublicKeyKind,
    pub signature: SignatureKind,
    pub issuer: &'a [u8],
    pub subject: &'a [u8],
    pub public_point: &'a [u8],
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
    let key_bits = key_info.expect(TAG_BIT_STRING)?;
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

    let public_point = match key_bits.value.split_first() {
        Some((&0, rest)) => rest,
        _ => &[],
    };
    Some(CertSummary {
        key,
        signature,
        issuer: issuer.value,
        subject: subject.value,
        public_point,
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
pub enum Pkcs8Protection {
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

/// The parts of a PBES2 `EncryptedPrivateKeyInfo` needed to decrypt it (see [`crate::pbes2`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncryptedPkcs8<'a> {
    pub prf: Prf,
    pub iterations: u32,
    pub aes256_cbc: bool,
    pub salt: &'a [u8],
    pub iv: &'a [u8],
    pub ciphertext: &'a [u8],
}

/// What [`parse_encrypted_pkcs8`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedPkcs8<'a> {
    /// Not PBES2 (for example the legacy PKCS#12 schemes).
    NotPbes2,
    /// PBES2 with a key derivation function other than PBKDF2.
    NotPbkdf2,
    Pbes2(EncryptedPkcs8<'a>),
}

/// Parse a DER `EncryptedPrivateKeyInfo` (PKCS#8). `None` when it is not a well-formed one. An
/// optional PBKDF2 `keyLength` other than 32 is refused (the cipher is AES-256).
#[must_use]
pub fn parse_encrypted_pkcs8(der: &[u8]) -> Option<ParsedPkcs8<'_>> {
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
        return Some(ParsedPkcs8::NotPbes2);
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
        return Some(ParsedPkcs8::NotPbkdf2);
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
        let key_length = item.as_ref().and_then(|tlv| small_unsigned(tlv.value));
        if key_length != Some(32) {
            return None;
        }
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
    let iv = cipher_fields.expect(TAG_OCTET_STRING)?;
    if !cipher_fields.is_empty() {
        return None;
    }
    Some(ParsedPkcs8::Pbes2(EncryptedPkcs8 {
        prf,
        iterations,
        aes256_cbc: cipher_oid.value == OID_AES256_CBC,
        salt: salt.value,
        iv: iv.value,
        ciphertext: data.value,
    }))
}

/// Summarise a DER `EncryptedPrivateKeyInfo` (PKCS#8). `None` when it is not one.
#[must_use]
pub fn summarize_encrypted_pkcs8(der: &[u8]) -> Option<Pkcs8Protection> {
    Some(match parse_encrypted_pkcs8(der)? {
        ParsedPkcs8::NotPbes2 => Pkcs8Protection::NotPbes2,
        ParsedPkcs8::NotPbkdf2 => Pkcs8Protection::NotPbkdf2,
        ParsedPkcs8::Pbes2(parameters) => Pkcs8Protection::Pbes2 {
            prf: parameters.prf,
            iterations: parameters.iterations,
            aes256_cbc: parameters.aes256_cbc,
        },
    })
}

/// What [`parse_pkcs8_ec_key`] learned about a decrypted PKCS#8 `PrivateKeyInfo`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcPrivateKey<'a> {
    /// The embedded public point (`04 || X || Y`, 97 bytes), when the key carries one. OpenSSL 3
    /// writes PKCS#8 EC keys without it, so `None` is common and means "cannot be checked".
    pub public_point: Option<&'a [u8]>,
}

/// Why a decrypted PKCS#8 structure was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EcKeyError {
    /// Not a well-formed `PrivateKeyInfo` holding an `ECPrivateKey`: what a wrong passphrase gives.
    Structure,
    /// Well-formed, but not an EC key on secp384r1 (P-256, RSA, ...).
    Curve,
}

/// Parse a decrypted PKCS#8 `PrivateKeyInfo` for an EC P-384 key (REQ-VAULT-004).
///
/// # Errors
/// [`EcKeyError::Structure`] when the bytes are not that structure, [`EcKeyError::Curve`] when they
/// are but the key is not on secp384r1.
pub fn parse_pkcs8_ec_key(der: &[u8]) -> Result<EcPrivateKey<'_>, EcKeyError> {
    let (info, trailing) = read_tlv(der).ok_or(EcKeyError::Structure)?;
    if !trailing.is_empty() || info.tag != TAG_SEQUENCE {
        return Err(EcKeyError::Structure);
    }
    let mut fields = Reader::new(info.value);
    let version = fields.expect(TAG_INTEGER).ok_or(EcKeyError::Structure)?;
    let algorithm = fields.expect(TAG_SEQUENCE).ok_or(EcKeyError::Structure)?;
    let private = fields
        .expect(TAG_OCTET_STRING)
        .ok_or(EcKeyError::Structure)?;
    if version.value != [0u8] {
        return Err(EcKeyError::Structure);
    }
    // An optional [0] attributes element may follow; nothing else is accepted.
    match fields.next() {
        Some(extra) if extra.tag == TAG_VERSION && fields.is_empty() => {}
        None if fields.is_empty() => {}
        _ => return Err(EcKeyError::Structure),
    }
    let mut algorithm_fields = Reader::new(algorithm.value);
    let algorithm_oid = algorithm_fields
        .expect(TAG_OID)
        .ok_or(EcKeyError::Structure)?;
    if algorithm_oid.value != OID_EC_PUBLIC_KEY {
        return Err(EcKeyError::Curve);
    }
    let curve = algorithm_fields.expect(TAG_OID).ok_or(EcKeyError::Curve)?;
    if curve.value != OID_SECP384R1 {
        return Err(EcKeyError::Curve);
    }
    if !algorithm_fields.is_empty() {
        return Err(EcKeyError::Structure);
    }
    let (ec_key, ec_trailing) = read_tlv(private.value).ok_or(EcKeyError::Structure)?;
    if !ec_trailing.is_empty() || ec_key.tag != TAG_SEQUENCE {
        return Err(EcKeyError::Structure);
    }
    let mut ec_fields = Reader::new(ec_key.value);
    let ec_version = ec_fields.expect(TAG_INTEGER).ok_or(EcKeyError::Structure)?;
    let scalar = ec_fields
        .expect(TAG_OCTET_STRING)
        .ok_or(EcKeyError::Structure)?;
    if ec_version.value != [1u8] || scalar.value.len() != P384_SCALAR_BYTES {
        return Err(EcKeyError::Structure);
    }
    let mut public_point = None;
    while let Some(item) = ec_fields.next() {
        if item.tag == TAG_VERSION {
            // [0] parameters: must name secp384r1 again.
            let named = Reader::new(item.value)
                .expect(TAG_OID)
                .ok_or(EcKeyError::Structure)?;
            if named.value != OID_SECP384R1 {
                return Err(EcKeyError::Curve);
            }
        } else if item.tag == TAG_PUBLIC_KEY {
            let bits = Reader::new(item.value)
                .expect(TAG_BIT_STRING)
                .ok_or(EcKeyError::Structure)?;
            match bits.value.split_first() {
                Some((&0, point))
                    if point.len() == P384_POINT_BYTES && point.first() == Some(&4) =>
                {
                    public_point = Some(point);
                }
                _ => return Err(EcKeyError::Structure),
            }
        } else {
            return Err(EcKeyError::Structure);
        }
    }
    if !ec_fields.is_empty() {
        return Err(EcKeyError::Structure);
    }
    Ok(EcPrivateKey { public_point })
}
