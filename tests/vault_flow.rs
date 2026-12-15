//! Unit tests: the vault flows - `kek-init`, sealing the enterprise key at the commit, opening
//! it at boot, the one-encryption-per-KEK rule, what destroys a KEK, and the record format
//! (REQ-VAULT-001 to REQ-VAULT-006). The vault is replaced by `common::vault::FakeVault`, which keeps
//! the contract the library relies on (no getter for the KEK, one encryption per KEK, fresh IVs).

mod common;

use common::vault::FakeVault;
use common::{
    SSID, chunks, commit_enterprise, enterprise_ready, enterprise_staged, hex, locked,
    locked_enterprise, pki, sealed_record, stage_text, with_kek,
};
use esp32c6_embassy_demo::config::{
    CommitError, CommitReadiness, ConfigError, ConfigField, Provisioning, ProvisioningState,
    UpdateOutcome,
};
use esp32c6_embassy_demo::contract::{
    MAX_SEALED_DER_BYTES, MAX_VAULT_RECORD_BYTES, VAULT_IV_BYTES, VAULT_RECORD_FIXED_BYTES,
    VAULT_TAG_BYTES,
};
use esp32c6_embassy_demo::keystore::KeyProtection;
use esp32c6_embassy_demo::vault::{
    KeyVault, NullVault, RECORD_MAGIC, RECORD_SUITE, RECORD_VERSION, RecordError, Sealed,
    VaultError, build_record, open_enterprise_key, parse_record,
};

/// Replace the staged key by `pem` (an empty write clears it, then it is uploaded in chunks).
fn restage_key(provisioning: &mut Provisioning, pem: &str) {
    assert_eq!(
        provisioning.stage(ConfigField::Key, b""),
        Ok(UpdateOutcome::Changed)
    );
    for chunk in chunks(pem, 200) {
        stage_text(provisioning, ConfigField::Key, chunk);
    }
}

fn restage_passphrase(provisioning: &mut Provisioning, text: &str) {
    stage_text(provisioning, ConfigField::KeyPassphrase, text);
}

// --- kek-init (REQ-VAULT-001) ---------------------------------------------------------------------------------

#[test]
fn req_vault_001_kek_init_draws_a_kek_once_per_connection() {
    let mut provisioning = enterprise_ready();
    let mut vault = FakeVault::new();
    assert!(!provisioning.kek_ready());
    assert_eq!(provisioning.init_kek(&mut vault), Ok(()));
    assert!(provisioning.kek_ready());
    assert!(vault.has_kek());
    assert_eq!(vault.generated, 1);
    // A second kek-init in the same connection is refused and changes nothing.
    assert_eq!(
        provisioning.init_kek(&mut vault),
        Err(ConfigError::KekExists)
    );
    assert_eq!(vault.generated, 1);
    assert!(vault.has_kek());
}

#[test]
fn req_vault_001_a_stale_kek_of_unknown_history_is_destroyed_never_reused() {
    let mut provisioning = enterprise_ready();
    let mut vault = FakeVault::new();
    // A KEK left in the vault by an earlier connection or a crash.
    assert_eq!(vault.generate_kek(), Ok(()));
    assert_eq!(
        provisioning.init_kek(&mut vault),
        Err(ConfigError::KekExists)
    );
    assert!(!vault.has_kek(), "the stale KEK must be gone");
    assert!(!provisioning.kek_ready());
    // The client sends kek-init again and now it works.
    assert_eq!(provisioning.init_kek(&mut vault), Ok(()));
    assert!(provisioning.kek_ready());
}

#[test]
fn req_vault_001_kek_init_is_refused_without_a_vault_or_a_key_store() {
    // A device with no key store: this build refuses before anything reaches the vault. The lab build
    // lowers the requirement to "none", so there the same request is allowed (the vault must exist).
    let mut no_store = Provisioning::with_key_protection(KeyProtection::None);
    let mut vault = FakeVault::new();
    let outcome = no_store.init_kek(&mut vault);
    if esp32c6_embassy_demo::keystore::required_key_protection() == KeyProtection::None {
        assert_eq!(outcome, Ok(()));
    } else {
        assert_eq!(outcome, Err(ConfigError::KeyStoreInsufficient));
        assert_eq!(vault.generated, 0, "nothing may reach the vault");
    }
    // A sufficient level but an absent vault: the vault error.
    let mut provisioning = enterprise_ready();
    let mut absent = FakeVault::absent();
    assert_eq!(provisioning.init_kek(&mut absent), Err(ConfigError::Vault));
    assert!(!provisioning.kek_ready());
    let mut null = NullVault;
    assert_eq!(provisioning.init_kek(&mut null), Err(ConfigError::Vault));
}

#[test]
fn req_vault_001_a_locked_or_faulted_device_refuses_kek_init() {
    let mut locked_device = locked();
    let mut vault = FakeVault::new();
    assert_eq!(locked_device.init_kek(&mut vault), Err(ConfigError::Locked));
    let mut faulted = Provisioning::from_stored(true, None, None, None, None);
    assert_eq!(faulted.init_kek(&mut vault), Err(ConfigError::Faulted));
    assert_eq!(vault.generated, 0);
}

#[test]
fn req_vault_001_the_kek_is_a_missing_field_until_it_exists() {
    let mut provisioning = enterprise_ready();
    stage_text(&mut provisioning, ConfigField::Mode, "wpa3-enterprise");
    assert!(provisioning.missing_fields().contains(&ConfigField::Kek));
    let mut vault = FakeVault::new();
    with_kek(&mut provisioning, &mut vault);
    assert!(!provisioning.missing_fields().contains(&ConfigField::Kek));
    // The KEK is never a staged value.
    assert_eq!(
        provisioning.stage(ConfigField::Kek, b"anything"),
        Err(ConfigError::Incomplete)
    );
    // A personal mode never asks for it.
    stage_text(&mut provisioning, ConfigField::Mode, "wpa2");
    assert!(!provisioning.missing_fields().contains(&ConfigField::Kek));
}

// --- The KEK's lifetime (REQ-VAULT-002) --------------------------------------------------------------------------

#[test]
fn req_vault_002_a_kek_dies_with_the_connection_that_created_it() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    assert!(provisioning.discard_kek(&mut vault));
    assert!(!provisioning.kek_ready());
    assert!(!vault.has_kek());
    // The commit that follows cannot happen: the KEK is a missing field again.
    assert_eq!(provisioning.prepare_commit(), Err(ConfigError::Incomplete));
    assert!(
        !provisioning.discard_kek(&mut vault),
        "nothing left to destroy"
    );
}

#[test]
fn req_vault_002_the_committed_kek_is_never_discarded() {
    let (mut provisioning, mut vault) = locked_enterprise("wpa3-enterprise");
    assert!(!provisioning.discard_kek(&mut vault));
    assert!(
        vault.has_kek(),
        "the committed KEK opens the key at every boot"
    );
}

#[test]
fn req_vault_002_a_kek_encrypts_exactly_once() {
    let mut vault = FakeVault::new();
    assert_eq!(vault.generate_kek(), Ok(()));
    let first = vault.seal(b"first plaintext");
    assert!(first.is_ok());
    assert_eq!(vault.seal(b"another plaintext"), Err(VaultError::KekUsed));
    assert_eq!(vault.seals, 1);
    // A new KEK may encrypt again, under a different IV.
    assert_eq!(vault.clear_kek(), Ok(()));
    assert_eq!(vault.generate_kek(), Ok(()));
    assert!(vault.seal(b"second plaintext").is_ok());
    assert_eq!(vault.ivs.len(), 2);
    assert_ne!(vault.ivs[0], vault.ivs[1]);
}

#[test]
fn req_vault_002_a_failed_persist_destroys_the_used_kek_and_a_retry_needs_a_new_one() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    let result =
        provisioning.commit_with_vault(&mut vault, |_| Err::<(), &str>("flash write failed"));
    assert_eq!(result, Err(CommitError::Persist("flash write failed")));
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    assert_eq!(vault.seals, 1);
    assert!(
        !vault.has_kek(),
        "a used KEK must not survive a failed commit"
    );
    assert!(!provisioning.kek_ready());
    // The staged values survive; the client sends kek-init again and commits again.
    assert_eq!(provisioning.prepare_commit(), Err(ConfigError::Incomplete));
    with_kek(&mut provisioning, &mut vault);
    assert_eq!(provisioning.readiness(), CommitReadiness::Ready);
    assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
    assert_eq!(vault.seals, 2);
    assert_ne!(
        vault.ivs[0], vault.ivs[1],
        "the retry used a different KEK and IV"
    );
}

#[test]
fn req_vault_002_a_failed_round_trip_destroys_the_used_kek() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa2-enterprise");
    vault.corrupt_next_seal = true;
    let mut calls = 0;
    let result = provisioning.commit_with_vault(&mut vault, |_| {
        calls += 1;
        Ok::<(), ()>(())
    });
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::Vault)));
    assert_eq!(
        calls, 0,
        "nothing is persisted when the vault round trip differs"
    );
    assert!(!vault.has_kek());
    assert!(!provisioning.kek_ready());
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

#[test]
fn req_vault_002_a_vault_that_vanished_before_the_seal_leaves_the_kek_flag_alone() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    vault.unavailable = true;
    let result = commit_enterprise(&mut provisioning, &mut vault);
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::Vault)));
    assert_eq!(vault.seals, 0);
    assert!(
        provisioning.kek_ready(),
        "no encryption happened, so the KEK was not used up"
    );
    // The staged values are intact: once the vault answers again the commit works.
    vault.unavailable = false;
    assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
}

// --- What the commit checks before it uses the KEK (REQ-VAULT-004) ----------------------------------------------------

#[test]
fn req_vault_004_the_opened_key_is_the_openssl_der_of_the_uploaded_key() {
    // This is the end-to-end check of the software PBES2 decryption against OpenSSL: the DER the vault
    // gets to seal equals what `openssl pkcs8 -nocrypt -outform DER` writes for the same file.
    for key in [pki::key_good(), pki::key_sha512()] {
        let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
        restage_key(&mut provisioning, &key);
        assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
        let record = sealed_record(&provisioning);
        let Ok(der) = open_enterprise_key(&mut vault, &record) else {
            panic!("the record must open");
        };
        assert_eq!(der.as_slice(), hex(pki::KEY_GOOD_DER_HEX).as_slice());
    }
}

#[test]
fn req_vault_004_a_wrong_passphrase_is_refused_by_the_device_and_costs_nothing() {
    for wrong in [
        "wrong-passphrase-x",
        "synthetic-test-passphrase-2",
        "xxxxxxxx",
    ] {
        let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
        restage_passphrase(&mut provisioning, wrong);
        let result = commit_enterprise(&mut provisioning, &mut vault);
        assert_eq!(
            result,
            Err(CommitError::Rejected(ConfigError::KeyPassphrase)),
            "{wrong}"
        );
        assert_eq!(
            vault.seals, 0,
            "a refusal before the vault must not use the KEK"
        );
        assert!(provisioning.kek_ready());
        assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
        // The client corrects the passphrase and commits again on the same KEK.
        restage_passphrase(&mut provisioning, pki::PASSPHRASE);
        assert!(
            commit_enterprise(&mut provisioning, &mut vault).is_ok(),
            "{wrong}"
        );
        assert_eq!(vault.seals, 1);
    }
}

#[test]
fn req_vault_004_only_p384_ec_keys_are_sealed() {
    for (name, key) in [("p256", pki::key_p256()), ("rsa", pki::key_rsa())] {
        let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
        restage_key(&mut provisioning, &key);
        assert_eq!(
            commit_enterprise(&mut provisioning, &mut vault),
            Err(CommitError::Rejected(ConfigError::KeyInvalid)),
            "{name}"
        );
        assert_eq!(vault.seals, 0, "{name}");
        assert!(provisioning.kek_ready(), "{name}");
    }
}

#[test]
fn req_vault_004_the_iteration_cap_protects_the_ble_task() {
    // 20001 iterations is refused when the key is uploaded (the status says why), long before any
    // PBKDF2 runs.
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    restage_key(&mut provisioning, &pki::key_hostile_iterations());
    assert_eq!(
        provisioning.readiness(),
        CommitReadiness::Invalid(ConfigError::KeyProtection)
    );
    assert_eq!(
        commit_enterprise(&mut provisioning, &mut vault),
        Err(CommitError::Rejected(ConfigError::KeyProtection))
    );
    assert_eq!(vault.seals, 0);
    // Exactly the cap (20000, SHA-512) is accepted and decrypts.
    let (mut at_cap, mut vault) = enterprise_staged("wpa3-enterprise");
    restage_key(&mut at_cap, &pki::key_max_iterations());
    assert_eq!(at_cap.readiness(), CommitReadiness::Ready);
    assert!(commit_enterprise(&mut at_cap, &mut vault).is_ok());
}

#[test]
fn req_vault_004_an_embedded_public_point_must_match_the_leaf_certificate() {
    // The key carries the leaf's point: accepted.
    let (mut matching, mut vault) = enterprise_staged("wpa3-enterprise");
    restage_key(&mut matching, &pki::key_with_public());
    assert!(commit_enterprise(&mut matching, &mut vault).is_ok());
    let Ok(der) = open_enterprise_key(&mut vault, &sealed_record(&matching)) else {
        panic!("the record must open");
    };
    assert_eq!(der.as_slice(), hex(pki::KEY_WITH_PUBLIC_DER_HEX).as_slice());
    // The key carries another key's point: refused before the KEK is used.
    let (mut wrong, mut vault) = enterprise_staged("wpa3-enterprise");
    restage_key(&mut wrong, &pki::key_wrong_public());
    assert_eq!(
        commit_enterprise(&mut wrong, &mut vault),
        Err(CommitError::Rejected(ConfigError::KeyCertMismatch))
    );
    assert_eq!(vault.seals, 0);
    assert!(wrong.kek_ready());
}

#[test]
fn req_vault_004_a_key_without_a_public_point_cannot_be_matched_and_is_accepted() {
    // OpenSSL 3 writes PKCS#8 EC keys without the public point, so for those the device cannot tell
    // whether the key belongs to the leaf. It accepts the key (it refused none of them would be a
    // device that rejects every OpenSSL key); only scripts/check_enterprise_credentials.py can tell.
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    restage_key(&mut provisioning, &pki::key_other());
    assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
}

// --- The record (REQ-VAULT-003) -----------------------------------------------------------------------------------------

fn sample_sealed(length: usize) -> Sealed {
    Sealed {
        iv: [7u8; VAULT_IV_BYTES],
        ciphertext: (0..length)
            .map(|index| u8::try_from(index % 251).unwrap_or(0))
            .collect(),
        tag: [9u8; VAULT_TAG_BYTES],
    }
}

#[test]
fn req_vault_003_a_record_round_trips_and_has_the_documented_layout() {
    let sealed = sample_sealed(83);
    let record = build_record(&sealed);
    assert_eq!(record.len(), VAULT_RECORD_FIXED_BYTES + 83);
    assert_eq!(record.get(..4), Some(&RECORD_MAGIC[..]));
    assert_eq!(record.get(4), Some(&RECORD_VERSION));
    assert_eq!(record.get(5), Some(&RECORD_SUITE));
    assert_eq!(record.get(6..18), Some(&sealed.iv[..]));
    assert_eq!(record.get(18..20), Some(&83u16.to_be_bytes()[..]));
    assert_eq!(record.get(20..103), Some(&sealed.ciphertext[..]));
    assert_eq!(record.get(103..), Some(&sealed.tag[..]));
    let Ok(parsed) = parse_record(&record) else {
        panic!("a record it built must parse");
    };
    assert_eq!(parsed.iv, sealed.iv);
    assert_eq!(parsed.ciphertext, sealed.ciphertext.as_slice());
    assert_eq!(parsed.tag, sealed.tag);
}

#[test]
fn req_vault_003_a_real_record_is_small_and_contains_neither_the_key_nor_the_passphrase() {
    let (provisioning, _vault) = locked_enterprise("wpa3-enterprise");
    let record = sealed_record(&provisioning);
    assert!(record.len() <= MAX_VAULT_RECORD_BYTES);
    assert_eq!(
        record.len(),
        VAULT_RECORD_FIXED_BYTES + 3 + 80,
        "an 80-byte DER plus its 3-byte framing"
    );
    let der = hex(pki::KEY_GOOD_DER_HEX);
    assert!(!record.windows(16).any(|window| window == &der[10..26]));
    assert!(
        !record
            .windows(8)
            .any(|window| window == pki::PASSPHRASE.as_bytes().get(..8).unwrap_or(&[]))
    );
}

#[test]
fn req_vault_003_every_truncation_and_every_changed_header_byte_is_refused() {
    let record = build_record(&sample_sealed(83));
    for cut in 0..record.len() {
        assert!(parse_record(&record[..cut]).is_err(), "cut at {cut}");
    }
    let mut longer = record.clone();
    longer.push(0);
    assert_eq!(parse_record(&longer), Err(RecordError::Length));
    for (index, expected) in [
        (0, RecordError::Magic),
        (3, RecordError::Magic),
        (4, RecordError::Version),
        (5, RecordError::Suite),
    ] {
        let mut changed = record.clone();
        changed[index] ^= 0x01;
        assert_eq!(parse_record(&changed), Err(expected), "byte {index}");
    }
    // A wrong length field.
    for index in [18, 19] {
        let mut changed = record.clone();
        changed[index] ^= 0x01;
        assert_eq!(
            parse_record(&changed),
            Err(RecordError::Length),
            "byte {index}"
        );
    }
}

#[test]
fn req_vault_003_the_size_limits_are_enforced() {
    let largest = build_record(&sample_sealed(MAX_SEALED_DER_BYTES + 3));
    assert_eq!(largest.len(), MAX_VAULT_RECORD_BYTES);
    assert!(parse_record(&largest).is_ok());
    let too_big = build_record(&sample_sealed(MAX_SEALED_DER_BYTES + 4));
    assert!(matches!(
        parse_record(&too_big),
        Err(RecordError::TooLarge | RecordError::Length)
    ));
    let smallest = build_record(&sample_sealed(4));
    assert!(parse_record(&smallest).is_ok());
    let too_small = build_record(&sample_sealed(3));
    assert!(parse_record(&too_small).is_err());
    assert_eq!(parse_record(&[]), Err(RecordError::TooShort));
}

// --- Opening a record at boot (REQ-VAULT-005) ----------------------------------------------------------------------------

#[test]
fn req_vault_005_a_record_does_not_open_under_another_kek_or_when_tampered() {
    let (provisioning, _vault) = locked_enterprise("wpa3-enterprise");
    let record = sealed_record(&provisioning);
    // Another device (or the same device after a reset) has another KEK.
    // (a different seed gives a different KEK)
    let mut other = FakeVault::with_seed(0x1234_5678_9abc_def1);
    assert_eq!(other.generate_kek(), Ok(()));
    assert_eq!(
        open_enterprise_key(&mut other, &record).err(),
        Some(VaultError::Authentication)
    );
    // Every changed byte of the sealed part is caught by the tag.
    let (device, mut vault) = locked_enterprise("wpa3-enterprise");
    let genuine = sealed_record(&device);
    for index in 6..genuine.len() {
        let mut damaged = genuine.clone();
        damaged[index] ^= 0x80;
        assert!(
            open_enterprise_key(&mut vault, &damaged).is_err(),
            "byte {index}"
        );
    }
}

#[test]
fn req_vault_005_framing_that_is_not_a_key_is_refused_even_when_it_authenticates() {
    let mut vault = FakeVault::new();
    assert_eq!(vault.generate_kek(), Ok(()));
    let sealed = vault
        .seal(b"garbage that is not a version, a length and a PKCS#8 key......")
        .ok();
    let Some(sealed) = sealed else {
        panic!("the fake vault must seal");
    };
    let record = build_record(&sealed);
    assert_eq!(
        open_enterprise_key(&mut vault, &record).err(),
        Some(VaultError::Failed)
    );
}

#[test]
fn req_vault_005_a_boot_with_a_working_vault_keeps_the_device_locked() {
    let (mut provisioning, mut vault) = locked_enterprise("wpa3-enterprise");
    assert!(provisioning.verify_vault(&mut vault));
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    assert!(provisioning.config().is_some());
}

#[test]
fn req_vault_005_a_boot_that_cannot_open_the_key_faults_the_device() {
    // The KEK is gone.
    let (mut lost_kek, mut vault) = locked_enterprise("wpa3-enterprise");
    assert_eq!(vault.clear_kek(), Ok(()));
    assert!(!lost_kek.verify_vault(&mut vault));
    assert_eq!(lost_kek.state(), ProvisioningState::Faulted);
    assert!(lost_kek.config().is_none());
    // The vault does not answer.
    let (mut no_vault, _vault) = locked_enterprise("wpa2-enterprise");
    assert!(!no_vault.verify_vault(&mut FakeVault::absent()));
    assert_eq!(no_vault.state(), ProvisioningState::Faulted);
    // A faulted device accepts nothing.
    assert_eq!(
        no_vault.stage(ConfigField::Ssid, SSID.as_bytes()),
        Err(ConfigError::Faulted)
    );
}

#[test]
fn req_vault_005_personal_and_unprovisioned_devices_ignore_the_vault_check() {
    let mut personal = locked();
    assert!(personal.verify_vault(&mut FakeVault::absent()));
    assert_eq!(personal.state(), ProvisioningState::Locked);
    let mut fresh = enterprise_ready();
    assert!(fresh.verify_vault(&mut FakeVault::absent()));
    assert_eq!(fresh.state(), ProvisioningState::Unprovisioned);
}

// --- Personality reset (REQ-VAULT-006) --------------------------------------------------------------------------------------

#[test]
fn req_vault_006_a_reset_leaves_no_kek_and_the_old_record_can_never_be_opened() {
    let (mut provisioning, mut vault) = locked_enterprise("wpa3-enterprise");
    let old_record = sealed_record(&provisioning);
    assert_eq!(vault.clear_kek(), Ok(()));
    provisioning.wipe();
    assert!(!vault.has_kek());
    assert_eq!(
        open_enterprise_key(&mut vault, &old_record).err(),
        Some(VaultError::KekMissing)
    );
    // Even after a new personality got a new KEK, the old record does not authenticate.
    with_kek(&mut provisioning, &mut vault);
    assert_eq!(
        open_enterprise_key(&mut vault, &old_record).err(),
        Some(VaultError::Authentication)
    );
}

#[test]
fn req_vault_006_clearing_a_kek_that_does_not_exist_succeeds() {
    let mut vault = FakeVault::new();
    assert_eq!(vault.clear_kek(), Ok(()));
    let mut null = NullVault;
    assert_eq!(
        null.clear_kek(),
        Ok(()),
        "a device without a vault must still be resettable"
    );
    assert_eq!(null.kek_present(), Err(VaultError::Unavailable));
    assert_eq!(null.generate_kek(), Err(VaultError::Unavailable));
    assert!(null.seal(b"x").is_err());
}
