//! Unit tests: the transport-neutral GATT profile that every BLE adapter delegates to
//! (REQ-GATT-001 to REQ-GATT-003, REQ-SEC-011).

mod common;

use common::{
    HTTPS_URL, IDENTITY, SECURE, SSID, chunks, locked, passphrase, pki, stage_all,
};
use esp32c6_freertos_demo::config::{ConfigError, Provisioning, ProvisioningState};
use esp32c6_freertos_demo::contract::{
    ATT_APP_BAD_COMMAND, ATT_APP_INCOMPLETE, ATT_APP_PERSIST_FAILED,
    ATT_INSUFFICIENT_AUTHENTICATION, ATT_INSUFFICIENT_ENCRYPTION, ATT_INVALID_VALUE_LENGTH,
    ATT_WRITE_NOT_PERMITTED, MAX_WRITE_BYTES,
};
use esp32c6_freertos_demo::gatt::{
    AttError, Characteristic, LinkSecurity, RejectReason, Rejection, WriteOutcome, handle_write,
    parse_uuid128_le,
};

fn write(
    provisioning: &mut Provisioning,
    characteristic: Characteristic,
    data: &[u8],
) -> WriteOutcome {
    handle_write(provisioning, SECURE, characteristic, data, |_| {
        Ok::<(), ()>(())
    })
}

fn rejected(att: u8, reason: RejectReason) -> WriteOutcome {
    WriteOutcome::Rejected(Rejection {
        att: AttError(att),
        reason,
    })
}

// --- Access rules (REQ-GATT-001) -----------------------------------------------------------------

#[test]
fn req_gatt_001_only_the_status_characteristic_is_readable() {
    assert_eq!(Characteristic::ALL.len(), 10);
    for characteristic in Characteristic::ALL {
        let is_status = characteristic == Characteristic::Status;
        assert_eq!(
            characteristic.is_readable(),
            is_status,
            "{characteristic:?}"
        );
        assert_eq!(
            characteristic.is_writable(),
            !is_status,
            "{characteristic:?}"
        );
        assert_eq!(characteristic.can_notify(), is_status, "{characteristic:?}");
    }
}

#[test]
fn req_gatt_001_uuids_and_names_are_unique() {
    for (index, first) in Characteristic::ALL.iter().enumerate() {
        for second in &Characteristic::ALL[index + 1..] {
            assert_ne!(first.uuid(), second.uuid());
            assert_ne!(first.name(), second.name());
        }
        assert!(parse_uuid128_le(first.uuid()).is_some(), "{first:?}");
    }
}

#[test]
fn req_gatt_001_writes_to_the_status_characteristic_are_refused() {
    let mut provisioning = Provisioning::new();
    let before = provisioning.clone();
    assert_eq!(
        write(&mut provisioning, Characteristic::Status, b"connected"),
        rejected(ATT_WRITE_NOT_PERMITTED, RejectReason::NotWritable)
    );
    assert_eq!(provisioning, before);
}

// --- Link security (REQ-SEC-011) ---------------------------------------------------------------------

#[test]
fn req_sec_011_an_insecure_link_is_refused_before_anything_else() {
    let weak_links = [
        (LinkSecurity::NONE, ATT_INSUFFICIENT_ENCRYPTION),
        (
            LinkSecurity {
                encrypted: false,
                authenticated: true,
                key_size: 16,
            },
            ATT_INSUFFICIENT_ENCRYPTION,
        ),
        (
            LinkSecurity {
                encrypted: true,
                authenticated: false,
                key_size: 16,
            },
            ATT_INSUFFICIENT_AUTHENTICATION,
        ),
        (
            LinkSecurity {
                encrypted: true,
                authenticated: true,
                key_size: 15,
            },
            ATT_INSUFFICIENT_AUTHENTICATION,
        ),
    ];
    for (link, expected) in weak_links {
        let mut provisioning = Provisioning::new();
        let before = provisioning.clone();
        let outcome = handle_write(
            &mut provisioning,
            link,
            Characteristic::Ssid,
            SSID.as_bytes(),
            |_| Ok::<(), ()>(()),
        );
        assert_eq!(
            outcome,
            rejected(expected, RejectReason::InsecureLink),
            "{link:?}"
        );
        assert_eq!(provisioning, before, "{link:?}");
    }
}

#[test]
fn req_sec_011_only_an_authenticated_encrypted_128_bit_link_is_secure() {
    assert!(SECURE.is_secure());
    assert!(!LinkSecurity::NONE.is_secure());
    assert!(
        !LinkSecurity {
            encrypted: true,
            authenticated: true,
            key_size: 0
        }
        .is_secure()
    );
    assert!(
        LinkSecurity {
            encrypted: true,
            authenticated: true,
            key_size: 32
        }
        .is_secure()
    );
}

#[test]
fn req_sec_011_an_insecure_link_cannot_commit() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    let mut calls = 0;
    let outcome = handle_write(
        &mut provisioning,
        LinkSecurity::NONE,
        Characteristic::Commit,
        b"commit",
        |_| {
            calls += 1;
            Ok::<(), ()>(())
        },
    );
    assert!(matches!(outcome, WriteOutcome::Rejected(_)));
    assert_eq!(calls, 0);
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

// --- Staging and ATT error mapping (REQ-GATT-002) ------------------------------------------------------

#[test]
fn req_gatt_002_a_valid_write_is_staged() {
    let mut provisioning = Provisioning::new();
    assert_eq!(
        write(&mut provisioning, Characteristic::Ssid, SSID.as_bytes()),
        WriteOutcome::Staged { changed: true }
    );
    assert_eq!(
        write(&mut provisioning, Characteristic::Ssid, SSID.as_bytes()),
        WriteOutcome::Staged { changed: false }
    );
}

#[test]
fn req_gatt_002_validation_errors_become_distinct_att_codes() {
    let long_ssid = "s".repeat(33);
    let oversized = vec![b'a'; MAX_WRITE_BYTES + 1];
    let sixty_four_q = passphrase(64);

    let mut cases: Vec<(Characteristic, Vec<u8>, ConfigError, u8)> = Vec::new();
    let mut add = |characteristic, data: &[u8], error, code| {
        cases.push((characteristic, data.to_vec(), error, code));
    };
    add(
        Characteristic::Ssid,
        long_ssid.as_bytes(),
        ConfigError::SsidTooLong,
        129,
    );
    add(
        Characteristic::Ssid,
        &[0xff, 0xfe],
        ConfigError::NotUtf8,
        128,
    );
    add(
        Characteristic::Ssid,
        &oversized,
        ConfigError::PayloadTooLarge,
        ATT_INVALID_VALUE_LENGTH,
    );
    add(
        Characteristic::Passphrase,
        b"short",
        ConfigError::PassphraseLength,
        131,
    );
    add(
        Characteristic::Passphrase,
        sixty_four_q.as_bytes(),
        ConfigError::PassphraseCharacters,
        132,
    );
    add(Characteristic::Mode, b"wpa1", ConfigError::ModeInvalid, 134);
    add(
        Characteristic::TelemetryUrl,
        b"ftp://telemetry.example.test/",
        ConfigError::UrlScheme,
        137,
    );
    add(
        Characteristic::TelemetryUrl,
        b"https://user:pw@telemetry.example.test/",
        ConfigError::UrlCredentials,
        138,
    );
    add(
        Characteristic::TelemetryUrl,
        b"https://telemetry.example.test:0/",
        ConfigError::UrlAuthority,
        139,
    );

    for (characteristic, data, error, code) in cases {
        let mut provisioning = Provisioning::new();
        let before = provisioning.clone();
        assert_eq!(
            write(&mut provisioning, characteristic, &data),
            rejected(code, RejectReason::Config(error)),
            "{characteristic:?} {error:?}"
        );
        assert_eq!(provisioning, before);
    }
}

#[test]
fn req_gatt_002_att_codes_for_config_errors_are_distinct_and_in_range() {
    let errors = [
        ConfigError::PayloadTooLarge,
        ConfigError::NotUtf8,
        ConfigError::SsidTooLong,
        ConfigError::ControlCharacter,
        ConfigError::PassphraseLength,
        ConfigError::PassphraseCharacters,
        ConfigError::Wpa3Passphrase,
        ConfigError::ModeInvalid,
        ConfigError::UrlTooLong,
        ConfigError::UrlInvalidCharacter,
        ConfigError::UrlScheme,
        ConfigError::UrlCredentials,
        ConfigError::UrlAuthority,
        ConfigError::Incomplete,
        ConfigError::Locked,
        ConfigError::Faulted,
        ConfigError::IdentityInvalid,
        ConfigError::PemFormat,
        ConfigError::ChainTooLarge,
        ConfigError::KeyTooLarge,
        ConfigError::ChainTooShort,
        ConfigError::ChainInvalid,
        ConfigError::ChainOrder,
        ConfigError::CertNotP384,
        ConfigError::CertSignature,
        ConfigError::KeyInvalid,
        ConfigError::KeyProtection,
        ConfigError::KeyPassphrase,
        ConfigError::CredentialMix,
    ];
    let mut application_codes = Vec::new();
    for error in errors {
        let code = error.att_code();
        match error {
            ConfigError::PayloadTooLarge => assert_eq!(code, ATT_INVALID_VALUE_LENGTH),
            ConfigError::Locked | ConfigError::Faulted => assert_eq!(code, ATT_WRITE_NOT_PERMITTED),
            _ => {
                assert!((128..=159).contains(&code), "{error:?} -> {code}");
                application_codes.push(code);
            }
        }
        assert!(!error.token().is_empty());
    }
    let count = application_codes.len();
    application_codes.sort_unstable();
    application_codes.dedup();
    assert_eq!(
        application_codes.len(),
        count,
        "application ATT codes must be distinct"
    );
}

// --- Commit through the profile (REQ-GATT-002) ---------------------------------------------------------

#[test]
fn req_gatt_002_commit_persists_then_locks() {
    let mut provisioning = Provisioning::new();
    for (characteristic, data) in [
        (Characteristic::Ssid, SSID.as_bytes()),
        (Characteristic::Passphrase, passphrase(12).as_bytes()),
        (Characteristic::TelemetryUrl, HTTPS_URL.as_bytes()),
    ] {
        assert_eq!(
            write(&mut provisioning, characteristic, data),
            WriteOutcome::Staged { changed: true }
        );
    }
    let mut calls = 0;
    let outcome = handle_write(
        &mut provisioning,
        SECURE,
        Characteristic::Commit,
        b"commit",
        |_| {
            calls += 1;
            Ok::<(), ()>(())
        },
    );
    assert_eq!(outcome, WriteOutcome::Committed);
    assert_eq!(calls, 1);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_gatt_002_commit_failures_map_to_att_codes_and_keep_the_device_open() {
    let mut incomplete = Provisioning::new();
    assert_eq!(
        write(&mut incomplete, Characteristic::Commit, b"commit"),
        rejected(
            ATT_APP_INCOMPLETE,
            RejectReason::Config(ConfigError::Incomplete)
        )
    );

    let mut ready = Provisioning::new();
    stage_all(&mut ready);
    assert_eq!(
        write(&mut ready, Characteristic::Commit, b"Commit"),
        rejected(ATT_APP_BAD_COMMAND, RejectReason::BadCommand)
    );
    let failed = handle_write(
        &mut ready,
        SECURE,
        Characteristic::Commit,
        b"commit",
        |_| Err::<(), &str>("flash write failed"),
    );
    assert_eq!(
        failed,
        rejected(ATT_APP_PERSIST_FAILED, RejectReason::PersistFailed)
    );
    assert_eq!(ready.state(), ProvisioningState::Unprovisioned);
    // The staged values survive, so the client can commit again.
    assert_eq!(
        write(&mut ready, Characteristic::Commit, b"commit"),
        WriteOutcome::Committed
    );
}

#[test]
fn req_gatt_002_a_locked_or_faulted_device_refuses_every_write() {
    let mut locked_device = locked();
    let mut faulted_device = Provisioning::from_stored(true, None, None, None, None);
    for characteristic in Characteristic::ALL {
        if !characteristic.is_writable() {
            continue;
        }
        for (device, error) in [
            (&mut locked_device, ConfigError::Locked),
            (&mut faulted_device, ConfigError::Faulted),
        ] {
            assert_eq!(
                write(device, characteristic, b"commit"),
                rejected(ATT_WRITE_NOT_PERMITTED, RejectReason::Config(error)),
                "{characteristic:?} {error:?}"
            );
        }
    }
    assert_eq!(locked_device.state(), ProvisioningState::Locked);
    assert_eq!(faulted_device.state(), ProvisioningState::Faulted);
}

#[test]
fn req_gatt_002_enterprise_credentials_go_through_the_profile_in_chunks() {
    let mut provisioning = Provisioning::new();
    let staged = WriteOutcome::Staged { changed: true };
    assert_eq!(write(&mut provisioning, Characteristic::Ssid, SSID.as_bytes()), staged);
    assert_eq!(write(&mut provisioning, Characteristic::Mode, b"wpa3-enterprise"), staged);
    assert_eq!(
        write(&mut provisioning, Characteristic::Identity, IDENTITY.as_bytes()),
        staged
    );
    for chunk in chunks(&pki::chain_good(), 180) {
        assert_eq!(
            write(&mut provisioning, Characteristic::EnterpriseChain, chunk.as_bytes()),
            staged
        );
    }
    for chunk in chunks(&pki::key_good(), 180) {
        assert_eq!(
            write(&mut provisioning, Characteristic::EnterpriseKey, chunk.as_bytes()),
            staged
        );
    }
    assert_eq!(
        write(
            &mut provisioning,
            Characteristic::EnterpriseKeyPassphrase,
            pki::PASSPHRASE.as_bytes()
        ),
        staged
    );
    assert_eq!(
        write(&mut provisioning, Characteristic::TelemetryUrl, HTTPS_URL.as_bytes()),
        staged
    );
    assert_eq!(
        write(&mut provisioning, Characteristic::Commit, b"commit"),
        WriteOutcome::Committed
    );
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_gatt_002_enterprise_problems_become_distinct_att_codes() {
    let oversized = vec![b'A'; MAX_WRITE_BYTES + 1];
    let cases: [(Characteristic, Vec<u8>, ConfigError, u8); 4] = [
        (
            Characteristic::Identity,
            b"has space".to_vec(),
            ConfigError::IdentityInvalid,
            143,
        ),
        (
            Characteristic::EnterpriseChain,
            "caf\u{e9}".as_bytes().to_vec(),
            ConfigError::PemFormat,
            144,
        ),
        (
            Characteristic::EnterpriseKeyPassphrase,
            b"short".to_vec(),
            ConfigError::KeyPassphrase,
            154,
        ),
        (
            Characteristic::EnterpriseKey,
            oversized,
            ConfigError::PayloadTooLarge,
            ATT_INVALID_VALUE_LENGTH,
        ),
    ];
    for (characteristic, data, error, code) in cases {
        let mut provisioning = Provisioning::new();
        let before = provisioning.clone();
        assert_eq!(
            write(&mut provisioning, characteristic, &data),
            rejected(code, RejectReason::Config(error)),
            "{characteristic:?}"
        );
        assert_eq!(provisioning, before);
    }
}

#[test]
fn req_gatt_002_a_commit_with_bad_credentials_names_the_problem() {
    let mut provisioning = Provisioning::new();
    assert_eq!(write(&mut provisioning, Characteristic::Ssid, SSID.as_bytes()), WriteOutcome::Staged { changed: true });
    let _ = write(&mut provisioning, Characteristic::Mode, b"wpa3-enterprise");
    let _ = write(&mut provisioning, Characteristic::Identity, IDENTITY.as_bytes());
    for chunk in chunks(&[pki::P256_LEAF, pki::P256_ROOT].concat(), 180) {
        let _ = write(&mut provisioning, Characteristic::EnterpriseChain, chunk.as_bytes());
    }
    for chunk in chunks(&pki::key_good(), 180) {
        let _ = write(&mut provisioning, Characteristic::EnterpriseKey, chunk.as_bytes());
    }
    let _ = write(
        &mut provisioning,
        Characteristic::EnterpriseKeyPassphrase,
        pki::PASSPHRASE.as_bytes(),
    );
    let _ = write(&mut provisioning, Characteristic::TelemetryUrl, HTTPS_URL.as_bytes());
    assert_eq!(
        write(&mut provisioning, Characteristic::Commit, b"commit"),
        rejected(150, RejectReason::Config(ConfigError::CertNotP384))
    );
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

#[test]
fn req_gatt_001_the_enterprise_characteristics_are_write_only() {
    for characteristic in [
        Characteristic::Identity,
        Characteristic::EnterpriseChain,
        Characteristic::EnterpriseKey,
        Characteristic::EnterpriseKeyPassphrase,
    ] {
        assert!(characteristic.is_writable(), "{characteristic:?}");
        assert!(!characteristic.is_readable(), "{characteristic:?}");
        assert!(!characteristic.can_notify(), "{characteristic:?}");
        assert!(characteristic.config_field().is_some(), "{characteristic:?}");
    }
}

// --- UUID parsing for adapters that need the stack's byte order (REQ-GATT-003) ----------------------------

#[test]
fn req_gatt_003_uuid_is_returned_in_little_endian_byte_order() {
    let expected = [
        0x4b, 0x91, 0x31, 0xc3, 0xc9, 0xc5, 0xcc, 0x8f, 0x9e, 0x45, 0xb5, 0x1f, 0x01, 0xc2, 0xaf,
        0x4f,
    ];
    assert_eq!(
        parse_uuid128_le("4fafc201-1fb5-459e-8fcc-c5c9c331914b"),
        Some(expected)
    );
    assert_eq!(
        parse_uuid128_le("4FAFC201-1FB5-459E-8FCC-C5C9C331914B"),
        Some(expected)
    );
}

#[test]
fn req_gatt_003_malformed_uuids_are_rejected() {
    for bad in [
        "",
        "4fafc201-1fb5-459e-8fcc-c5c9c331914",
        "4fafc201-1fb5-459e-8fcc-c5c9c331914bb",
        "4fafc2011fb5-459e-8fcc-c5c9c331914b0",
        "4fafc201-1fb5-459e-8fcc-c5c9c331914g",
        "{4fafc201-1fb5-459e-8fcc-c5c9c331914b}",
        "4fafc201_1fb5_459e_8fcc_c5c9c331914b",
    ] {
        assert_eq!(parse_uuid128_le(bad), None, "{bad}");
    }
}
