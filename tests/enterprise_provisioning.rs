//! Unit tests: the enterprise (EAP-TLS) side of the write-once provisioning lifecycle - mode
//! selection, the KEK, chunked upload, consistency of credentials with the mode, persistence,
//! locking (REQ-PROV-013, REQ-PROV-014, REQ-ENT-001, REQ-ENT-003, REQ-ENT-004, REQ-SEC-001,
//! REQ-SEC-013, REQ-VAULT-003, REQ-RAII-006). The vault is replaced by `common::vault::FakeVault`.

mod common;

use common::vault::FakeVault;
use common::{
    HTTPS_URL, IDENTITY, SSID, chunks, commit_enterprise, enterprise_ready, enterprise_staged, hex,
    locked, locked_enterprise, passphrase, pki, sealed_record, stage_all, stage_enterprise,
    stage_text, with_kek,
};
use esp32c6_embassy_demo::config::{
    CommitError, CommitReadiness, ConfigError, ConfigField, Provisioning, ProvisioningState,
    StoredValues, UpdateOutcome, WifiMode, stored_values_match,
};
use esp32c6_embassy_demo::contract::{MAX_ENT_CHAIN_BYTES, MAX_ENT_KEY_BYTES, MAX_WRITE_BYTES};
use esp32c6_embassy_demo::keystore::required_key_protection;
use esp32c6_embassy_demo::pem::normalize_pem;
use esp32c6_embassy_demo::vault::{RECORD_MAGIC, open_enterprise_key, parse_record};

// --- Selecting an enterprise mode (REQ-PROV-013) --------------------------------------------------------

#[test]
fn req_prov_013_both_enterprise_modes_can_be_requested_at_first_use() {
    for (text, expected) in [
        ("wpa2-enterprise", WifiMode::Wpa2Enterprise),
        ("wpa3-enterprise", WifiMode::Wpa3Enterprise),
        (" WPA3-Enterprise\r\n", WifiMode::Wpa3Enterprise),
    ] {
        let (mut provisioning, mut vault) = enterprise_staged(text);
        assert_eq!(provisioning.readiness(), CommitReadiness::Ready, "{text}");
        assert!(
            commit_enterprise(&mut provisioning, &mut vault).is_ok(),
            "{text}"
        );
        assert_eq!(provisioning.state(), ProvisioningState::Locked);
        let Some(config) = provisioning.config() else {
            panic!("a committed device has a configuration");
        };
        assert_eq!(config.mode, expected);
        assert!(config.enterprise.is_some());
        assert!(config.password.is_empty());
    }
}

#[test]
fn req_prov_013_the_default_mode_is_still_wpa3_personal() {
    let provisioning = locked();
    let Some(config) = provisioning.config() else {
        panic!("a committed device has a configuration");
    };
    assert_eq!(config.mode, WifiMode::Wpa3);
    assert!(config.enterprise.is_none());
    assert!(!config.mode.is_enterprise());
}

#[test]
fn req_prov_013_an_enterprise_mode_asks_for_its_own_fields() {
    let mut provisioning = enterprise_ready();
    stage_text(&mut provisioning, ConfigField::Mode, "wpa3-enterprise");
    // The KEK is one of the things still missing until `kek-init` has run.
    assert_eq!(
        provisioning.missing_fields(),
        vec![
            ConfigField::Ssid,
            ConfigField::Kek,
            ConfigField::Identity,
            ConfigField::Chain,
            ConfigField::Key,
            ConfigField::KeyPassphrase,
            ConfigField::TelemetryUrl,
        ]
    );
    // Changing the mind before the commit changes what is asked for.
    stage_text(&mut provisioning, ConfigField::Mode, "wpa2");
    assert_eq!(
        provisioning.missing_fields(),
        vec![
            ConfigField::Ssid,
            ConfigField::Password,
            ConfigField::TelemetryUrl
        ]
    );
}

#[test]
fn req_prov_013_a_wifi_passphrase_cannot_accompany_an_enterprise_mode() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    stage_text(&mut provisioning, ConfigField::Password, &passphrase(12));
    assert_eq!(
        provisioning.readiness(),
        CommitReadiness::Invalid(ConfigError::CredentialMix)
    );
    assert_eq!(
        provisioning.prepare_commit(),
        Err(ConfigError::CredentialMix)
    );
    let mut calls = 0;
    let result = provisioning.commit_with_vault(&mut vault, |_| {
        calls += 1;
        Ok::<(), ()>(())
    });
    assert_eq!(
        result,
        Err(CommitError::Rejected(ConfigError::CredentialMix))
    );
    assert_eq!(calls, 0);
    assert_eq!(vault.seals, 0, "a refused commit must not use the KEK");
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

#[test]
fn req_prov_013_enterprise_material_cannot_accompany_a_personal_mode() {
    for field in [
        ConfigField::Identity,
        ConfigField::Chain,
        ConfigField::Key,
        ConfigField::KeyPassphrase,
    ] {
        let mut provisioning = enterprise_ready();
        stage_all(&mut provisioning);
        let text = match field {
            ConfigField::Identity => IDENTITY.to_string(),
            ConfigField::KeyPassphrase => pki::PASSPHRASE.to_string(),
            _ => "-----BEGIN CERTIFICATE-----\n".to_string(),
        };
        stage_text(&mut provisioning, field, &text);
        assert_eq!(
            provisioning.readiness(),
            CommitReadiness::Invalid(ConfigError::CredentialMix),
            "{field:?}"
        );
        assert_eq!(
            provisioning.prepare_commit(),
            Err(ConfigError::CredentialMix)
        );
    }
}

#[test]
fn req_prov_013_enterprise_material_without_a_mode_is_reported_as_a_mix() {
    // The operator staged the credentials but forgot the mode, which defaults to WPA3-Personal.
    let mut provisioning = enterprise_ready();
    stage_text(&mut provisioning, ConfigField::Identity, IDENTITY);
    assert_eq!(
        provisioning.readiness(),
        CommitReadiness::Invalid(ConfigError::CredentialMix)
    );
    stage_text(&mut provisioning, ConfigField::Mode, "wpa2-enterprise");
    assert!(matches!(
        provisioning.readiness(),
        CommitReadiness::Missing(_)
    ));
}

// --- Chunked upload (REQ-PROV-014) ------------------------------------------------------------------------

#[test]
fn req_prov_014_chunks_are_appended_in_order_and_normalised_at_commit() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
    let Some(config) = provisioning.config() else {
        panic!("a committed device has a configuration");
    };
    let Some(enterprise) = &config.enterprise else {
        panic!("an enterprise configuration has credentials");
    };
    assert_eq!(enterprise.identity, IDENTITY);
    assert_eq!(enterprise.chain_pem, normalize_pem(&pki::chain_good()));
    assert!(parse_record(&enterprise.sealed_key).is_ok());
}

#[test]
fn req_prov_014_chunk_boundaries_do_not_matter() {
    for size in [1, 7, 64, 200, 511, MAX_WRITE_BYTES] {
        let mut provisioning = enterprise_ready();
        let mut vault = FakeVault::new();
        with_kek(&mut provisioning, &mut vault);
        stage_text(&mut provisioning, ConfigField::Ssid, SSID);
        stage_text(&mut provisioning, ConfigField::Mode, "wpa2-enterprise");
        stage_text(&mut provisioning, ConfigField::Identity, IDENTITY);
        for chunk in chunks(&pki::chain_good(), size) {
            stage_text(&mut provisioning, ConfigField::Chain, chunk);
        }
        for chunk in chunks(&pki::key_good(), size) {
            stage_text(&mut provisioning, ConfigField::Key, chunk);
        }
        stage_text(
            &mut provisioning,
            ConfigField::KeyPassphrase,
            pki::PASSPHRASE,
        );
        stage_text(&mut provisioning, ConfigField::TelemetryUrl, HTTPS_URL);
        assert_eq!(
            provisioning.readiness(),
            CommitReadiness::Ready,
            "chunk size {size}"
        );
    }
}

#[test]
fn req_prov_014_an_empty_write_clears_a_staged_value() {
    for field in [
        ConfigField::Identity,
        ConfigField::Chain,
        ConfigField::Key,
        ConfigField::KeyPassphrase,
    ] {
        let mut provisioning = enterprise_ready();
        stage_text(&mut provisioning, ConfigField::Mode, "wpa3-enterprise");
        let text = match field {
            ConfigField::Identity => IDENTITY,
            ConfigField::KeyPassphrase => pki::PASSPHRASE,
            _ => "-----BEGIN CERTIFICATE-----\n",
        };
        stage_text(&mut provisioning, field, text);
        assert!(!provisioning.missing_fields().contains(&field), "{field:?}");
        assert_eq!(
            provisioning.stage(field, b""),
            Ok(UpdateOutcome::Changed),
            "{field:?}"
        );
        assert!(provisioning.missing_fields().contains(&field), "{field:?}");
        assert_eq!(
            provisioning.stage(field, b""),
            Ok(UpdateOutcome::Unchanged),
            "{field:?}"
        );
    }
}

#[test]
fn req_prov_014_chunks_are_limited_in_size_and_content() {
    let mut provisioning = enterprise_ready();
    let before = provisioning.clone();
    let oversized = vec![b'A'; MAX_WRITE_BYTES + 1];
    assert_eq!(
        provisioning.stage(ConfigField::Chain, &oversized),
        Err(ConfigError::PayloadTooLarge)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Chain, "caf\u{e9}".as_bytes()),
        Err(ConfigError::PemFormat)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Key, b"abc\x00def"),
        Err(ConfigError::PemFormat)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Chain, &[0xff, 0xfe]),
        Err(ConfigError::NotUtf8)
    );
    assert_eq!(provisioning, before);
}

#[test]
fn req_prov_014_the_chain_and_the_key_have_a_total_size_limit() {
    let block = "A".repeat(MAX_WRITE_BYTES);
    let mut provisioning = enterprise_ready();
    for _ in 0..(MAX_ENT_CHAIN_BYTES / MAX_WRITE_BYTES) {
        assert_eq!(
            provisioning.stage(ConfigField::Chain, block.as_bytes()),
            Ok(UpdateOutcome::Changed)
        );
    }
    let before = provisioning.clone();
    assert_eq!(
        provisioning.stage(ConfigField::Chain, b"A"),
        Err(ConfigError::ChainTooLarge)
    );
    assert_eq!(provisioning, before);
    for _ in 0..(MAX_ENT_KEY_BYTES / MAX_WRITE_BYTES) {
        assert_eq!(
            provisioning.stage(ConfigField::Key, block.as_bytes()),
            Ok(UpdateOutcome::Changed)
        );
    }
    let before = provisioning.clone();
    assert_eq!(
        provisioning.stage(ConfigField::Key, b"A"),
        Err(ConfigError::KeyTooLarge)
    );
    assert_eq!(provisioning, before);
}

#[test]
fn req_prov_014_a_duplicated_chunk_is_caught_before_the_lock() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    assert_eq!(provisioning.readiness(), CommitReadiness::Ready);
    // A write that was repeated after a timeout appends the first chunk a second time.
    let chain = pki::chain_good();
    let Some(first) = chunks(&chain, 200).into_iter().next() else {
        panic!("the chain has chunks");
    };
    stage_text(&mut provisioning, ConfigField::Chain, first);
    assert_eq!(
        provisioning.readiness(),
        CommitReadiness::Invalid(ConfigError::PemFormat)
    );
    let mut calls = 0;
    let result = provisioning.commit_with_vault(&mut vault, |_| {
        calls += 1;
        Ok::<(), ()>(())
    });
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::PemFormat)));
    assert_eq!(calls, 0);
    assert_eq!(vault.seals, 0, "nothing was sealed, so the KEK is intact");
    assert!(provisioning.kek_ready());
    // Clearing and uploading again repairs it.
    assert_eq!(
        provisioning.stage(ConfigField::Chain, b""),
        Ok(UpdateOutcome::Changed)
    );
    for chunk in chunks(&chain, 200) {
        stage_text(&mut provisioning, ConfigField::Chain, chunk);
    }
    assert_eq!(provisioning.readiness(), CommitReadiness::Ready);
}

#[test]
fn req_prov_014_a_truncated_upload_is_caught_before_the_lock() {
    let (mut provisioning, _vault) = enterprise_staged("wpa2-enterprise");
    assert_eq!(
        provisioning.stage(ConfigField::Chain, b""),
        Ok(UpdateOutcome::Changed)
    );
    // Only the first 1000 bytes arrive, in writes of the permitted size.
    let chain = pki::chain_good();
    for chunk in chunks(&chain[..1000], 200) {
        stage_text(&mut provisioning, ConfigField::Chain, chunk);
    }
    assert_eq!(
        provisioning.readiness(),
        CommitReadiness::Invalid(ConfigError::PemFormat)
    );
}

#[test]
fn req_prov_010_leaving_discards_staged_enterprise_credentials() {
    let (mut provisioning, _vault) = enterprise_staged("wpa3-enterprise");
    assert!(provisioning.clear_staged());
    stage_text(&mut provisioning, ConfigField::Mode, "wpa3-enterprise");
    // The KEK is not a staged value: it is destroyed by `discard_kek`, tested in vault_flow.rs.
    assert_eq!(provisioning.missing_fields().len(), 6);
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

// --- What a commit checks (REQ-ENT-001, REQ-ENT-002) ---------------------------------------------------------------

#[test]
fn req_ent_001_the_status_names_the_first_credential_problem() {
    let cases: [(&str, String, ConfigError); 4] = [
        (
            "p256",
            [pki::P256_LEAF, pki::P256_ROOT].concat(),
            ConfigError::CertNotP384,
        ),
        (
            "sha256",
            [pki::SHA256_LEAF, pki::SHA256_ROOT].concat(),
            ConfigError::CertSignature,
        ),
        (
            "order",
            [pki::INTERMEDIATE, pki::LEAF, pki::ROOT].concat(),
            ConfigError::ChainOrder,
        ),
        ("short", pki::LEAF.to_string(), ConfigError::ChainTooShort),
    ];
    for (name, bad_chain, expected) in cases {
        let (mut provisioning, _vault) = enterprise_staged("wpa3-enterprise");
        assert_eq!(
            provisioning.stage(ConfigField::Chain, b""),
            Ok(UpdateOutcome::Changed)
        );
        for chunk in chunks(&bad_chain, 200) {
            stage_text(&mut provisioning, ConfigField::Chain, chunk);
        }
        assert_eq!(
            provisioning.readiness(),
            CommitReadiness::Invalid(expected),
            "{name}"
        );
        assert_eq!(provisioning.prepare_commit(), Err(expected), "{name}");
    }
}

#[test]
fn req_ent_002_a_weak_key_or_passphrase_is_refused() {
    let (mut weak_key, _vault) = enterprise_staged("wpa3-enterprise");
    assert_eq!(
        weak_key.stage(ConfigField::Key, b""),
        Ok(UpdateOutcome::Changed)
    );
    for chunk in chunks(&pki::key_aes128(), 200) {
        stage_text(&mut weak_key, ConfigField::Key, chunk);
    }
    assert_eq!(
        weak_key.readiness(),
        CommitReadiness::Invalid(ConfigError::KeyProtection)
    );
    // A short passphrase is refused when it is written, and nothing changes.
    let mut provisioning = enterprise_ready();
    let before = provisioning.clone();
    assert_eq!(
        provisioning.stage(ConfigField::KeyPassphrase, b"short"),
        Err(ConfigError::KeyPassphrase)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Identity, b"has space"),
        Err(ConfigError::IdentityInvalid)
    );
    assert_eq!(provisioning, before);
}

// --- Persistence and the lock (REQ-ENT-003, REQ-VAULT-003) -------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn stored_enterprise_values<'a>(
    ssid: &'a str,
    mode: &'a str,
    url: &'a str,
    identity: &'a str,
    chain: &'a str,
    sealed: &'a [u8],
) -> StoredValues<'a> {
    StoredValues {
        done: true,
        ssid: Some(ssid),
        password: None,
        mode: Some(mode),
        telemetry_url: Some(url),
        identity: Some(identity),
        chain_pem: Some(chain),
        sealed_key: Some(sealed),
        key_protection: required_key_protection(),
        kek_present: true,
    }
}

#[test]
fn req_ent_003_enterprise_credentials_survive_a_reload() {
    let (provisioning, _vault) = locked_enterprise("wpa3-enterprise");
    let Some(config) = provisioning.config() else {
        panic!("a committed device has a configuration");
    };
    let Some(enterprise) = &config.enterprise else {
        panic!("an enterprise configuration has credentials");
    };
    let values = stored_enterprise_values(
        &config.ssid,
        config.mode.as_str(),
        &config.telemetry_url,
        &enterprise.identity,
        &enterprise.chain_pem,
        &enterprise.sealed_key,
    );
    let reloaded = Provisioning::from_stored_values(&values);
    assert_eq!(reloaded.state(), ProvisioningState::Locked);
    assert_eq!(reloaded.config(), Some(config));
    assert!(stored_values_match(config, &values));
    // A stored value that differs from the committed one is not a match.
    let other_identity = stored_enterprise_values(
        &config.ssid,
        config.mode.as_str(),
        &config.telemetry_url,
        "someone-else@example.test",
        &enterprise.chain_pem,
        &enterprise.sealed_key,
    );
    assert!(!stored_values_match(config, &other_identity));
    let mut other_record = enterprise.sealed_key.clone();
    if let Some(byte) = other_record.get_mut(30) {
        *byte ^= 0x01;
    }
    let damaged = stored_enterprise_values(
        &config.ssid,
        config.mode.as_str(),
        &config.telemetry_url,
        &enterprise.identity,
        &enterprise.chain_pem,
        &other_record,
    );
    assert!(!stored_values_match(config, &damaged));
}

#[test]
fn req_ent_003_a_stored_enterprise_configuration_with_a_bad_part_is_faulted() {
    let (committed, _vault) = locked_enterprise("wpa3-enterprise");
    let record = sealed_record(&committed);
    let chain = normalize_pem(&pki::chain_good());
    let leaf_only = normalize_pem(pki::LEAF);
    let good = stored_enterprise_values(
        SSID,
        "wpa3-enterprise",
        HTTPS_URL,
        IDENTITY,
        &chain,
        &record,
    );
    assert_eq!(
        Provisioning::from_stored_values(&good).state(),
        ProvisioningState::Locked
    );
    let mut bad_magic = record.clone();
    bad_magic[0] ^= 0xff;
    let truncated = record[..record.len() - 1].to_vec();
    let broken: [(&str, StoredValues<'_>); 10] = [
        (
            "no identity",
            StoredValues {
                identity: None,
                ..good
            },
        ),
        (
            "no chain",
            StoredValues {
                chain_pem: None,
                ..good
            },
        ),
        (
            "no sealed key",
            StoredValues {
                sealed_key: None,
                ..good
            },
        ),
        (
            "leaf only",
            StoredValues {
                chain_pem: Some(&leaf_only),
                ..good
            },
        ),
        (
            "damaged record magic",
            StoredValues {
                sealed_key: Some(&bad_magic),
                ..good
            },
        ),
        (
            "truncated record",
            StoredValues {
                sealed_key: Some(&truncated),
                ..good
            },
        ),
        (
            "the vault lost the KEK",
            StoredValues {
                kek_present: false,
                ..good
            },
        ),
        (
            "both kinds of secret",
            StoredValues {
                password: Some("a-wifi-passphrase"),
                ..good
            },
        ),
        (
            "unknown mode",
            StoredValues {
                mode: Some("wpa4-enterprise"),
                ..good
            },
        ),
        (
            "empty record",
            StoredValues {
                sealed_key: Some(&[]),
                ..good
            },
        ),
    ];
    for (name, values) in broken {
        let provisioning = Provisioning::from_stored_values(&values);
        assert_eq!(provisioning.state(), ProvisioningState::Faulted, "{name}");
        assert!(provisioning.config().is_none(), "{name}");
    }
}

#[test]
fn req_ent_003_stored_personal_values_with_enterprise_leftovers_are_faulted() {
    let (committed, _vault) = locked_enterprise("wpa3-enterprise");
    let record = sealed_record(&committed);
    let chain = normalize_pem(&pki::chain_good());
    let password = passphrase(12);
    let personal = StoredValues {
        done: true,
        ssid: Some(SSID),
        password: Some(&password),
        mode: Some("wpa3"),
        telemetry_url: Some(HTTPS_URL),
        ..StoredValues::default()
    };
    assert_eq!(
        Provisioning::from_stored_values(&personal).state(),
        ProvisioningState::Locked
    );
    for leftover in [
        StoredValues {
            identity: Some(IDENTITY),
            ..personal
        },
        StoredValues {
            chain_pem: Some(&chain),
            ..personal
        },
        StoredValues {
            sealed_key: Some(&record),
            ..personal
        },
    ] {
        assert_eq!(
            Provisioning::from_stored_values(&leftover).state(),
            ProvisioningState::Faulted
        );
    }
}

#[test]
fn req_ent_003_a_locked_enterprise_device_refuses_every_write() {
    for mode in ["wpa2-enterprise", "wpa3-enterprise"] {
        let (mut provisioning, _vault) = locked_enterprise(mode);
        let before = provisioning.clone();
        for field in [
            ConfigField::Ssid,
            ConfigField::Password,
            ConfigField::Mode,
            ConfigField::TelemetryUrl,
            ConfigField::Identity,
            ConfigField::Chain,
            ConfigField::Key,
            ConfigField::KeyPassphrase,
        ] {
            assert_eq!(
                provisioning.stage(field, b"wpa3"),
                Err(ConfigError::Locked),
                "{mode} {field:?}"
            );
            // Even an empty write, which would clear a staged value, is refused.
            assert_eq!(
                provisioning.stage(field, b""),
                Err(ConfigError::Locked),
                "{mode} {field:?}"
            );
        }
        assert_eq!(provisioning, before);
    }
}

#[test]
fn req_ent_003_debug_output_never_shows_the_key_or_the_passphrase() {
    let key = pki::key_good();
    let Some(key_line) = key.lines().nth(1) else {
        panic!("the key has a body");
    };
    assert!(key_line.len() > 20);
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    let staged = format!("{provisioning:?}");
    assert!(!staged.contains(pki::PASSPHRASE), "{staged}");
    assert!(!staged.contains(key_line), "{staged}");
    assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
    let committed = format!("{provisioning:?} {:?}", provisioning.config());
    assert!(!committed.contains(pki::PASSPHRASE), "{committed}");
    assert!(!committed.contains(key_line), "{committed}");
    assert!(
        !committed.contains(&pki::KEY_GOOD_DER_HEX[..24]),
        "{committed}"
    );
    assert!(committed.contains(IDENTITY), "{committed}");
    assert!(committed.contains("chain_bytes"), "{committed}");
    assert!(committed.contains("sealed_key_bytes"), "{committed}");
}

// --- What the supplicant is given (REQ-ENT-004, REQ-VAULT-005) -----------------------------------------------------------------

#[test]
fn req_ent_004_the_issuing_cas_are_the_trust_anchors_and_the_chain_is_the_client_certificate() {
    let (provisioning, _vault) = locked_enterprise("wpa3-enterprise");
    let Some(config) = provisioning.config() else {
        panic!("a committed device has a configuration");
    };
    let Some(enterprise) = &config.enterprise else {
        panic!("an enterprise configuration has credentials");
    };
    let client = enterprise.client_certificate_pem();
    let authorities = enterprise.ca_pem();
    assert_eq!(client.matches("-----BEGIN CERTIFICATE-----").count(), 3);
    assert_eq!(
        authorities.matches("-----BEGIN CERTIFICATE-----").count(),
        2
    );
    assert!(client.starts_with(&normalize_pem(pki::LEAF)));
    assert!(client.ends_with(authorities));
    assert!(!authorities.contains(normalize_pem(pki::LEAF).lines().nth(1).unwrap_or("x")));
    assert!(authorities.starts_with("-----BEGIN CERTIFICATE-----"));
}

#[test]
fn req_vault_005_the_stored_record_opens_to_the_key_the_supplicant_is_given() {
    let (provisioning, mut vault) = locked_enterprise("wpa3-enterprise");
    let record = sealed_record(&provisioning);
    let Ok(der) = open_enterprise_key(&mut vault, &record) else {
        panic!("the vault must open its own record");
    };
    assert_eq!(der.as_slice(), hex(pki::KEY_GOOD_DER_HEX).as_slice());
    // Every boot opens it again with the stored IV.
    for _ in 0..3 {
        let Ok(again) = open_enterprise_key(&mut vault, &record) else {
            panic!("a later open must work too");
        };
        assert_eq!(again, der);
    }
    assert_eq!(record.get(..4), Some(&RECORD_MAGIC[..]));
}

// --- Factory reset (REQ-SEC-013) ---------------------------------------------------------------------------------------

#[test]
fn req_sec_013_a_reset_removes_enterprise_credentials_and_reopens_provisioning() {
    let (mut provisioning, mut vault) = locked_enterprise("wpa3-enterprise");
    // The firmware destroys the KEK first, then wipes the state.
    assert!(esp_clear(&mut vault));
    provisioning.wipe();
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    assert!(provisioning.config().is_none());
    assert!(!provisioning.kek_ready());
    assert!(!vault.has_kek());
    // It can be provisioned again, in either family, with a fresh KEK.
    assert_eq!(provisioning.missing_fields().len(), 3);
    with_kek(&mut provisioning, &mut vault);
    stage_enterprise(&mut provisioning, "wpa2-enterprise");
    assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

fn esp_clear(vault: &mut FakeVault) -> bool {
    use esp32c6_embassy_demo::vault::KeyVault;
    vault.clear_kek().is_ok()
}

// --- The enterprise key is not kept at all after the commit (REQ-RAII-006, REQ-VAULT-003) -------------------------

#[test]
fn req_raii_006_an_enterprise_configuration_has_no_secret_left_to_release() {
    let (mut provisioning, _vault) = locked_enterprise("wpa3-enterprise");
    // Nothing in the committed configuration is secret: the key is only a sealed record.
    assert!(!provisioning.release_secrets());
    let Some(config) = provisioning.config() else {
        panic!("the configuration must stay");
    };
    let Some(enterprise) = &config.enterprise else {
        panic!("an enterprise configuration has credentials");
    };
    assert_eq!(enterprise.identity, IDENTITY);
    assert_eq!(enterprise.chain_pem, normalize_pem(&pki::chain_good()));
    assert_eq!(config.ssid, SSID);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    let rendered = format!("{provisioning:?}");
    assert!(!rendered.contains(pki::PASSPHRASE), "{rendered}");
}
