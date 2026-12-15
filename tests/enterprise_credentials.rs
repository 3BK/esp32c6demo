//! Unit tests: validation of the enterprise credentials - PEM and base64 handling, the DER checks
//! on certificates and on the encrypted private key, identity and passphrase rules
//! (REQ-ENT-001, REQ-ENT-002, REQ-PROV-013).

mod common;

use common::pki;
use esp32c6_embassy_demo::config::{ConfigError, normalize_identity};
use esp32c6_embassy_demo::der::{
    EcKeyError, Pkcs8Protection, Prf, PublicKeyKind, SignatureKind, parse_pkcs8_ec_key,
    summarize_certificate, summarize_encrypted_pkcs8,
};
use esp32c6_embassy_demo::enterprise::{
    validate_chain, validate_identity, validate_key, validate_key_passphrase,
};
use esp32c6_embassy_demo::pem::{
    PemError, base64_decode, is_pem_text_byte, normalize_pem, parse_blocks, split_first_block,
};

fn chain(parts: &[&str]) -> String {
    normalize_pem(&parts.concat())
}

// --- Certificate chain (REQ-ENT-001) ----------------------------------------------------------------

#[test]
fn req_ent_001_a_leaf_with_its_issuers_is_accepted() {
    assert_eq!(validate_chain(&normalize_pem(&pki::chain_good())), Ok(3));
    assert_eq!(validate_chain(&normalize_pem(&pki::chain_two())), Ok(2));
}

#[test]
fn req_ent_001_the_leaf_alone_is_not_enough() {
    assert_eq!(
        validate_chain(&chain(&[pki::LEAF])),
        Err(ConfigError::ChainTooShort)
    );
}

#[test]
fn req_ent_001_the_chain_must_be_leaf_first_and_linked() {
    let misordered = chain(&[pki::INTERMEDIATE, pki::LEAF, pki::ROOT]);
    assert_eq!(validate_chain(&misordered), Err(ConfigError::ChainOrder));
    let reversed = chain(&[pki::ROOT, pki::INTERMEDIATE, pki::LEAF]);
    assert_eq!(validate_chain(&reversed), Err(ConfigError::ChainOrder));
    let unlinked = chain(&[pki::LEAF, pki::OTHER_CA]);
    assert_eq!(validate_chain(&unlinked), Err(ConfigError::ChainOrder));
}

#[test]
fn req_ent_001_only_p384_keys_are_accepted() {
    let p256 = chain(&[pki::P256_LEAF, pki::P256_ROOT]);
    assert_eq!(validate_chain(&p256), Err(ConfigError::CertNotP384));
    let rsa = chain(&[pki::RSA_LEAF, pki::ROOT]);
    assert_eq!(validate_chain(&rsa), Err(ConfigError::CertNotP384));
}

#[test]
fn req_ent_001_only_ecdsa_sha384_signatures_are_accepted() {
    let sha256 = chain(&[pki::SHA256_LEAF, pki::SHA256_ROOT]);
    assert_eq!(validate_chain(&sha256), Err(ConfigError::CertSignature));
}

#[test]
fn req_ent_001_the_chain_must_be_plain_pem_certificates() {
    for text in [
        "hello world\n".to_string(),
        pki::key_good(),
        // A certificate whose armour is closed with the wrong label.
        pki::LEAF.replace("END CERTIFICATE", "END TRUSTED CERTIFICATE"),
        // A certificate that is never closed.
        pki::LEAF.replace("-----END CERTIFICATE-----", ""),
        // Text between the blocks.
        [pki::LEAF, "note: do not edit\n", pki::INTERMEDIATE].concat(),
    ] {
        assert_eq!(
            validate_chain(&normalize_pem(&text)),
            Err(ConfigError::PemFormat),
            "{text}"
        );
    }
}

#[test]
fn req_ent_001_the_chain_may_not_have_more_than_six_certificates() {
    let seven = chain(&[&pki::chain_good(), &pki::chain_good(), pki::LEAF]);
    assert_eq!(validate_chain(&seven), Err(ConfigError::ChainTooLarge));
}

#[test]
fn req_ent_001_line_ends_and_blank_lines_do_not_matter() {
    let messy = pki::chain_good().replace('\n', "\r\n\r\n");
    let normal = normalize_pem(&pki::chain_good());
    assert_eq!(normalize_pem(&messy), normal);
    assert_eq!(validate_chain(&normalize_pem(&messy)), Ok(3));
}

#[test]
fn req_ent_001_normalised_text_is_stable() {
    let once = normalize_pem(&pki::chain_good());
    assert_eq!(normalize_pem(&once), once);
    assert!(once.ends_with('\n'));
    assert!(!once.contains('\r'));
}

#[test]
fn req_ent_001_the_certificate_summary_names_key_and_signature() {
    let Ok(blocks) = parse_blocks(&normalize_pem(&pki::chain_good()), 6) else {
        panic!("the good chain must parse");
    };
    assert_eq!(blocks.len(), 3);
    for block in &blocks {
        assert_eq!(block.label, "CERTIFICATE");
        let Some(summary) = summarize_certificate(&block.der) else {
            panic!("the certificate must parse");
        };
        assert_eq!(summary.key, PublicKeyKind::EcP384);
        assert_eq!(summary.signature, SignatureKind::EcdsaSha384);
    }
    // The leaf was issued by the intermediate CA, which was issued by the root.
    let summaries: Vec<_> = blocks
        .iter()
        .filter_map(|block| summarize_certificate(&block.der))
        .collect();
    assert_eq!(summaries.len(), 3);
    assert_eq!(summaries[0].issuer, summaries[1].subject);
    assert_eq!(summaries[1].issuer, summaries[2].subject);
    // The root is self-issued.
    assert_eq!(summaries[2].issuer, summaries[2].subject);
}

#[test]
fn req_ent_001_damaged_certificates_are_rejected_and_never_panic() {
    let Ok(blocks) = parse_blocks(&normalize_pem(&pki::chain_good()), 6) else {
        panic!("the good chain must parse");
    };
    let der = &blocks[0].der;
    // Every truncation, at every 7th length, either parses (never, for a strict prefix) or not.
    for cut in (0..der.len()).step_by(7) {
        assert!(summarize_certificate(&der[..cut]).is_none(), "cut at {cut}");
    }
    // Flipping bytes may or may not break the structure, but must never panic.
    for position in (0..der.len()).step_by(11) {
        let mut damaged = der.clone();
        damaged[position] ^= 0xff;
        let _ = summarize_certificate(&damaged);
    }
    // Trailing garbage is refused.
    let mut padded = der.clone();
    padded.push(0);
    assert!(summarize_certificate(&padded).is_none());
    assert!(summarize_certificate(&[]).is_none());
    assert!(summarize_certificate(&[0x30]).is_none());
    assert!(summarize_certificate(&[0x30, 0x80]).is_none());
}

// --- PEM and base64 ------------------------------------------------------------------------------------

#[test]
fn req_ent_001_base64_is_strict() {
    assert_eq!(base64_decode("QUJD"), Ok(b"ABC".to_vec()));
    assert_eq!(base64_decode("QUI="), Ok(b"AB".to_vec()));
    assert_eq!(base64_decode("QQ=="), Ok(b"A".to_vec()));
    for bad in [
        "",
        "QUJ",
        "QU*D",
        "QUJ=",
        "QR==",
        "Q===QUJD",
        "QUJD====",
        "QU JD",
        "QUJD\n",
        "QUJD=QUJD",
    ] {
        assert_eq!(base64_decode(bad), Err(PemError::Base64), "{bad:?}");
    }
    // The URL-safe alphabet is not accepted.
    assert_eq!(base64_decode("-_-_"), Err(PemError::Base64));
}

#[test]
fn req_ent_001_pem_armour_is_strict() {
    let good = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
    let Ok(blocks) = parse_blocks(good, 1) else {
        panic!("a minimal block must parse");
    };
    assert_eq!(blocks[0].label, "CERTIFICATE");
    assert_eq!(blocks[0].der, b"ABC".to_vec());

    let cases = [
        ("", PemError::Empty),
        ("\n\n", PemError::Empty),
        ("text\n", PemError::Armor),
        ("-----BEGIN CERTIFICATE-----\nQUJD\n", PemError::Armor),
        (
            "-----BEGIN CERTIFICATE-----\nQUJD\n-----END KEY-----\n",
            PemError::Armor,
        ),
        (
            "-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nQUJD\n",
            PemError::Armor,
        ),
        ("-----BEGIN -----\nQUJD\n-----END -----\n", PemError::Label),
        (
            "-----BEGIN certificate-----\nQUJD\n-----END certificate-----\n",
            PemError::Label,
        ),
        (
            "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n\
             -----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n",
            PemError::TooManyBlocks,
        ),
        (
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
            PemError::Base64,
        ),
        (
            "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
            PemError::Base64,
        ),
    ];
    for (text, expected) in cases {
        assert_eq!(parse_blocks(text, 1), Err(expected), "{text:?}");
    }
}

#[test]
fn req_ent_001_pem_text_bytes_are_printable_ascii_and_white_space() {
    for byte in [
        b'A', b'z', b'0', b'+', b'/', b'=', b'-', b' ', b'\n', b'\r', b'\t',
    ] {
        assert!(is_pem_text_byte(byte), "{byte}");
    }
    for byte in [0u8, 7, 0x1b, 0x7f, 0x80, 0xc3, 0xff] {
        assert!(!is_pem_text_byte(byte), "{byte}");
    }
}

#[test]
fn req_ent_001_the_chain_splits_into_the_leaf_and_its_issuers() {
    let text = normalize_pem(&pki::chain_good());
    let Some((leaf, issuers)) = split_first_block(&text) else {
        panic!("a chain of three must split");
    };
    assert_eq!(leaf.matches("-----BEGIN ").count(), 1);
    assert_eq!(issuers.matches("-----BEGIN ").count(), 2);
    assert_eq!(format!("{leaf}{issuers}"), text);
    assert!(split_first_block(&normalize_pem(pki::LEAF)).is_none());
    assert!(split_first_block("").is_none());
}

// --- Private key (REQ-ENT-002) -----------------------------------------------------------------------------

#[test]
fn req_ent_002_aes256_with_pbkdf2_sha384_or_sha512_is_accepted() {
    assert_eq!(validate_key(&normalize_pem(&pki::key_good())), Ok(()));
    assert_eq!(validate_key(&normalize_pem(&pki::key_sha512())), Ok(()));
}

#[test]
fn req_ent_002_weaker_protection_is_refused() {
    for key in [
        pki::key_aes128(),
        pki::key_sha256_prf(),
        pki::key_low_iterations(),
    ] {
        assert_eq!(
            validate_key(&normalize_pem(&key)),
            Err(ConfigError::KeyProtection)
        );
    }
}

#[test]
fn req_ent_002_the_key_must_be_an_encrypted_pkcs8_block() {
    for key in [
        pki::key_unencrypted(),
        pki::key_legacy(),
        pki::LEAF.to_string(),
        [pki::key_good(), pki::key_good()].concat(),
        String::new(),
        "not a key\n".to_string(),
    ] {
        assert_eq!(
            validate_key(&normalize_pem(&key)),
            Err(ConfigError::KeyInvalid)
        );
    }
}

#[test]
fn req_ent_002_the_key_protection_summary_is_exact() {
    let Ok(blocks) = parse_blocks(&normalize_pem(&pki::key_good()), 1) else {
        panic!("the good key must parse");
    };
    assert_eq!(
        summarize_encrypted_pkcs8(&blocks[0].der),
        Some(Pkcs8Protection::Pbes2 {
            prf: Prf::Sha384,
            iterations: 10_000,
            aes256_cbc: true,
        })
    );
    let Ok(weak) = parse_blocks(&normalize_pem(&pki::key_aes128()), 1) else {
        panic!("the AES-128 key must parse");
    };
    assert_eq!(
        summarize_encrypted_pkcs8(&weak[0].der),
        Some(Pkcs8Protection::Pbes2 {
            prf: Prf::Sha384,
            iterations: 10_000,
            aes256_cbc: false,
        })
    );
    // A certificate is not an EncryptedPrivateKeyInfo.
    let Ok(certificate) = parse_blocks(&normalize_pem(pki::LEAF), 1) else {
        panic!("the leaf must parse");
    };
    assert_eq!(summarize_encrypted_pkcs8(&certificate[0].der), None);
}

#[test]
fn req_ent_002_damaged_keys_are_rejected_and_never_panic() {
    let Ok(blocks) = parse_blocks(&normalize_pem(&pki::key_good()), 1) else {
        panic!("the good key must parse");
    };
    let der = &blocks[0].der;
    for cut in 0..der.len() {
        assert!(
            summarize_encrypted_pkcs8(&der[..cut]).is_none(),
            "cut at {cut}"
        );
    }
    for position in 0..der.len() {
        let mut damaged = der.clone();
        damaged[position] ^= 0xff;
        let _ = summarize_encrypted_pkcs8(&damaged);
    }
}

#[test]
fn req_ent_002_the_passphrase_has_a_length_and_character_policy() {
    assert_eq!(validate_key_passphrase(pki::PASSPHRASE), Ok(()));
    assert_eq!(validate_key_passphrase(&"q".repeat(8)), Ok(()));
    assert_eq!(validate_key_passphrase(&"q".repeat(128)), Ok(()));
    assert_eq!(validate_key_passphrase("with spaces ok"), Ok(()));
    for bad in [
        "q".repeat(7),
        "q".repeat(129),
        String::new(),
        "abcdefg\u{e9}h".to_string(),
        "abcdefgh\n".to_string(),
        "abcdefgh\t".to_string(),
    ] {
        assert_eq!(
            validate_key_passphrase(&bad),
            Err(ConfigError::KeyPassphrase),
            "{bad:?}"
        );
    }
}

// --- Identity (REQ-PROV-013) ------------------------------------------------------------------------------------

#[test]
fn req_prov_013_the_identity_is_printable_ascii_without_spaces() {
    assert_eq!(validate_identity("device-0001@example.test"), Ok(()));
    assert_eq!(validate_identity("a"), Ok(()));
    assert_eq!(validate_identity(&"i".repeat(64)), Ok(()));
    for bad in [
        String::new(),
        "i".repeat(65),
        "with space".to_string(),
        "tab\there".to_string(),
        "caf\u{e9}".to_string(),
        "line\n".to_string(),
    ] {
        assert_eq!(
            validate_identity(&bad),
            Err(ConfigError::IdentityInvalid),
            "{bad:?}"
        );
    }
    assert_eq!(
        normalize_identity("  device-0001@example.test \r\n"),
        "device-0001@example.test"
    );
}

// --- The iteration cap and the decrypted key (REQ-ENT-002, REQ-VAULT-004) -------------------------------------

#[test]
fn req_ent_002_the_iteration_count_must_be_within_the_range_the_device_can_run() {
    assert_eq!(
        validate_key(&normalize_pem(&pki::key_max_iterations())),
        Ok(())
    );
    assert_eq!(
        validate_key(&normalize_pem(&pki::key_hostile_iterations())),
        Err(ConfigError::KeyProtection)
    );
    assert_eq!(
        validate_key(&normalize_pem(&pki::key_low_iterations())),
        Err(ConfigError::KeyProtection)
    );
}

#[test]
fn req_vault_004_a_certificate_reports_its_public_point() {
    let Ok(blocks) = parse_blocks(&normalize_pem(pki::LEAF), 1) else {
        panic!("the leaf must parse");
    };
    let Some(summary) = summarize_certificate(&blocks[0].der) else {
        panic!("the certificate must parse");
    };
    assert_eq!(summary.public_point.len(), 97);
    assert_eq!(summary.public_point.first(), Some(&4u8));
    assert_eq!(
        summary.public_point,
        common::hex(pki::LEAF_PUBLIC_POINT_HEX).as_slice()
    );
}

#[test]
fn req_vault_004_a_decrypted_p384_key_is_recognised_with_or_without_its_public_point() {
    let plain = common::hex(pki::KEY_GOOD_DER_HEX);
    assert_eq!(
        parse_pkcs8_ec_key(&plain).map(|key| key.public_point),
        Ok(None)
    );
    let with_public = common::hex(pki::KEY_WITH_PUBLIC_DER_HEX);
    let leaf_point = common::hex(pki::LEAF_PUBLIC_POINT_HEX);
    assert_eq!(
        parse_pkcs8_ec_key(&with_public).map(|key| key.public_point),
        Ok(Some(leaf_point.as_slice()))
    );
}

#[test]
fn req_vault_004_a_structure_that_is_not_a_p384_key_is_refused_by_kind() {
    let plain = common::hex(pki::KEY_GOOD_DER_HEX);
    // Garbage, truncations and trailing bytes: a wrong passphrase looks like this.
    assert_eq!(parse_pkcs8_ec_key(&[]).err(), Some(EcKeyError::Structure));
    assert_eq!(
        parse_pkcs8_ec_key(&[0x30, 0x03, 0x02, 0x01, 0x00]).err(),
        Some(EcKeyError::Structure)
    );
    for cut in 0..plain.len() {
        assert!(parse_pkcs8_ec_key(&plain[..cut]).is_err(), "cut at {cut}");
    }
    let mut trailing = plain.clone();
    trailing.push(0);
    assert_eq!(
        parse_pkcs8_ec_key(&trailing).err(),
        Some(EcKeyError::Structure)
    );
    // The same structure on another curve: the last byte of the secp384r1 OID changed.
    let oid = [0x2b, 0x81, 0x04, 0x00, 0x22];
    let Some(at) = plain.windows(5).position(|window| window == oid) else {
        panic!("the OID must be in the DER");
    };
    let mut other_curve = plain.clone();
    other_curve[at + 4] = 0x0a;
    assert_eq!(
        parse_pkcs8_ec_key(&other_curve).err(),
        Some(EcKeyError::Curve)
    );
    // Flipping any byte never panics.
    for position in 0..plain.len() {
        let mut damaged = plain.clone();
        damaged[position] ^= 0xff;
        let _ = parse_pkcs8_ec_key(&damaged);
    }
}
