//! Unit tests: the key-store protection levels and the policy that decides whether an enterprise
//! private key may be accepted at all (REQ-KEY-001, REQ-KEY-002, REQ-KEY-003).
//!
//! The 0.7.0 requirement was a hardware-resident P-384 key, which the ESP32-C6 cannot provide. The
//! design now is a key sealed under a vault-held KEK (`hw-sealed`). The default build requires that
//! level; the lab build requires nothing (the vault must still work). These tests assert the gate
//! *relative to what the build requires*, so they hold under the default build and `insecure-lab`.

mod common;

use common::vault::FakeVault;
use common::{
    HTTPS_URL, IDENTITY, SSID, commit_enterprise, enterprise_ready, locked, locked_enterprise, pki,
    sealed_record, stage_all, stage_enterprise, stage_enterprise_best_effort, with_kek,
};
use esp32c6_embassy_demo::config::{
    ConfigError, ConfigField, Provisioning, ProvisioningState, StoredValues, UpdateOutcome,
};
use esp32c6_embassy_demo::keystore::{
    KeyProtection, KeyStore, key_store_allows, required_key_protection,
};
use esp32c6_embassy_demo::pem::normalize_pem;

/// Every level the device could report that is strictly weaker than this build requires.
fn too_weak() -> Vec<KeyProtection> {
    KeyProtection::ALL
        .into_iter()
        .filter(|level| *level < required_key_protection())
        .collect()
}

/// Every level that is enough for this build.
fn sufficient() -> Vec<KeyProtection> {
    KeyProtection::ALL
        .into_iter()
        .filter(|level| *level >= required_key_protection())
        .collect()
}

// --- The levels (REQ-KEY-003) ------------------------------------------------------------------------------

#[test]
fn req_key_003_levels_are_ordered_weakest_first() {
    assert!(KeyProtection::None < KeyProtection::HwSealed);
    assert!(KeyProtection::HwSealed < KeyProtection::HardwareResident);
    let mut sorted = KeyProtection::ALL;
    sorted.sort();
    assert_eq!(sorted, KeyProtection::ALL);
    assert_eq!(KeyProtection::default(), KeyProtection::None);
}

#[test]
fn req_key_003_levels_have_stable_spellings() {
    assert_eq!(KeyProtection::None.as_str(), "none");
    assert_eq!(KeyProtection::HwSealed.as_str(), "hw-sealed");
    assert_eq!(
        KeyProtection::HardwareResident.as_str(),
        "hardware-resident"
    );
    for level in KeyProtection::ALL {
        assert_eq!(level.to_string(), level.as_str());
    }
}

#[test]
fn req_key_003_the_requirement_is_chosen_by_cargo_features_only() {
    let expected = if cfg!(feature = "insecure-lab") {
        KeyProtection::None
    } else {
        KeyProtection::HwSealed
    };
    assert_eq!(required_key_protection(), expected);
}

#[test]
fn req_key_003_the_default_build_needs_a_hw_sealed_key_store() {
    if cfg!(feature = "insecure-lab") {
        return;
    }
    assert_eq!(required_key_protection(), KeyProtection::HwSealed);
    assert!(!key_store_allows(KeyProtection::None));
    assert!(key_store_allows(KeyProtection::HwSealed));
    assert!(key_store_allows(KeyProtection::HardwareResident));
}

#[test]
fn req_key_003_a_platform_key_store_reports_one_level() {
    struct Mock(KeyProtection);
    impl KeyStore for Mock {
        fn protection(&self) -> KeyProtection {
            self.0
        }
        fn name(&self) -> &'static str {
            "test key store"
        }
    }
    for level in KeyProtection::ALL {
        let store = Mock(level);
        assert_eq!(store.protection(), level);
        assert_eq!(
            key_store_allows(store.protection()),
            level >= required_key_protection()
        );
        assert!(!store.name().is_empty());
    }
}

// --- Staging is refused on a device that cannot protect the key (REQ-KEY-001) -----------------------------

#[test]
fn req_key_001_enterprise_material_is_accepted_when_the_key_store_is_enough() {
    for level in sufficient() {
        let mut provisioning = Provisioning::with_key_protection(level);
        let mut vault = FakeVault::new();
        with_kek(&mut provisioning, &mut vault);
        stage_enterprise(&mut provisioning, "wpa3-enterprise");
        assert!(
            commit_enterprise(&mut provisioning, &mut vault).is_ok(),
            "{level}"
        );
        assert_eq!(provisioning.state(), ProvisioningState::Locked);
    }
}

#[test]
fn req_key_001_an_enterprise_mode_is_refused_at_the_first_write_on_a_weak_device() {
    for level in too_weak() {
        for mode in ["wpa2-enterprise", "wpa3-enterprise", " WPA3-ENTERPRISE\r\n"] {
            let mut provisioning = Provisioning::with_key_protection(level);
            let before = provisioning.clone();
            assert_eq!(
                provisioning.stage(ConfigField::Mode, mode.as_bytes()),
                Err(ConfigError::KeyStoreInsufficient),
                "{level} {mode:?}"
            );
            assert_eq!(provisioning, before);
        }
    }
}

#[test]
fn req_key_001_enterprise_material_is_refused_before_it_is_stored_in_ram() {
    for level in too_weak() {
        for (field, text) in [
            (ConfigField::Identity, IDENTITY.to_string()),
            (
                ConfigField::Chain,
                "-----BEGIN CERTIFICATE-----\n".to_string(),
            ),
            (
                ConfigField::Key,
                "-----BEGIN ENCRYPTED PRIVATE KEY".to_string(),
            ),
            (ConfigField::KeyPassphrase, pki::PASSPHRASE.to_string()),
        ] {
            let mut provisioning = Provisioning::with_key_protection(level);
            let before = provisioning.clone();
            assert_eq!(
                provisioning.stage(field, text.as_bytes()),
                Err(ConfigError::KeyStoreInsufficient),
                "{level} {field:?}"
            );
            // Nothing was kept: not even a copy of a private key in RAM.
            assert_eq!(provisioning, before);
        }
    }
}

#[test]
fn req_key_001_kek_init_is_refused_on_a_weak_device_and_never_reaches_the_vault() {
    for level in too_weak() {
        let mut provisioning = Provisioning::with_key_protection(level);
        let mut vault = FakeVault::new();
        assert_eq!(
            provisioning.init_kek(&mut vault),
            Err(ConfigError::KeyStoreInsufficient),
            "{level}"
        );
        assert_eq!(vault.generated, 0, "{level}");
        assert!(!provisioning.kek_ready());
    }
}

#[test]
fn req_key_001_clearing_a_value_is_always_allowed() {
    for level in too_weak() {
        let mut provisioning = Provisioning::with_key_protection(level);
        for field in [
            ConfigField::Identity,
            ConfigField::Chain,
            ConfigField::Key,
            ConfigField::KeyPassphrase,
        ] {
            assert_eq!(
                provisioning.stage(field, b""),
                Ok(UpdateOutcome::Unchanged),
                "{field:?}"
            );
        }
    }
}

#[test]
fn req_key_001_a_refusal_has_its_own_att_code_and_status_token() {
    let error = ConfigError::KeyStoreInsufficient;
    assert_eq!(error.att_code(), 156);
    assert_eq!(error.token(), "keystore");
    assert!(error.to_string().contains("key"));
    assert!(!error.to_string().is_empty());
}

#[test]
fn req_key_001_the_commit_checks_the_key_store_again() {
    // Defence in depth: even if enterprise material were somehow staged, the commit asks again.
    for level in sufficient() {
        let mut provisioning = Provisioning::with_key_protection(level);
        let mut vault = FakeVault::new();
        with_kek(&mut provisioning, &mut vault);
        stage_enterprise(&mut provisioning, "wpa2-enterprise");
        assert!(provisioning.prepare_commit().is_ok());
    }
    for level in too_weak() {
        let mut provisioning = Provisioning::with_key_protection(level);
        let mut vault = FakeVault::new();
        stage_enterprise_best_effort(&mut provisioning, "wpa2-enterprise");
        assert!(provisioning.prepare_commit().is_err(), "{level}");
        assert!(
            commit_enterprise(&mut provisioning, &mut vault).is_err(),
            "{level}"
        );
        assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
        assert_eq!(vault.seals, 0, "{level}");
    }
}

// --- A stored enterprise configuration needs the key store and the KEK (REQ-KEY-001, REQ-VAULT-005) ------------

#[test]
fn req_key_001_a_stored_enterprise_configuration_is_trusted_only_with_a_sufficient_key_store() {
    let (committed, _vault) = locked_enterprise("wpa3-enterprise");
    let record = sealed_record(&committed);
    let chain = normalize_pem(&pki::chain_good());
    for level in KeyProtection::ALL {
        let values = StoredValues {
            done: true,
            ssid: Some(SSID),
            mode: Some("wpa3-enterprise"),
            telemetry_url: Some(HTTPS_URL),
            identity: Some(IDENTITY),
            chain_pem: Some(&chain),
            sealed_key: Some(&record),
            key_protection: level,
            kek_present: true,
            ..StoredValues::default()
        };
        let provisioning = Provisioning::from_stored_values(&values);
        let expected = if key_store_allows(level) {
            ProvisioningState::Locked
        } else {
            // The device lost its key store (or never had one): it must not use the key.
            ProvisioningState::Faulted
        };
        assert_eq!(provisioning.state(), expected, "{level}");
        assert_eq!(provisioning.key_protection(), level);
        assert_eq!(
            provisioning.config().is_some(),
            expected == ProvisioningState::Locked
        );
    }
}

#[test]
fn req_key_002_personal_modes_do_not_depend_on_the_key_store() {
    for level in KeyProtection::ALL {
        let mut provisioning = Provisioning::with_key_protection(level);
        stage_all(&mut provisioning);
        assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok(), "{level}");
        let password = "q".repeat(12);
        let stored = StoredValues {
            done: true,
            ssid: Some(SSID),
            password: Some(&password),
            mode: Some("wpa3"),
            telemetry_url: Some(HTTPS_URL),
            key_protection: level,
            ..StoredValues::default()
        };
        assert_eq!(
            Provisioning::from_stored_values(&stored).state(),
            ProvisioningState::Locked,
            "{level}"
        );
    }
}

// --- The level is measured, carried and kept (REQ-KEY-002) -----------------------------------------------------

#[test]
fn req_key_002_a_new_state_assumes_the_weakest_level() {
    assert_eq!(Provisioning::new().key_protection(), KeyProtection::None);
    for level in KeyProtection::ALL {
        assert_eq!(
            Provisioning::with_key_protection(level).key_protection(),
            level
        );
    }
}

#[test]
fn req_key_002_the_level_comes_from_storage_loading_even_when_unprovisioned() {
    for level in KeyProtection::ALL {
        let unprovisioned = StoredValues {
            key_protection: level,
            ..StoredValues::default()
        };
        let provisioning = Provisioning::from_stored_values(&unprovisioned);
        assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
        assert_eq!(provisioning.key_protection(), level);
    }
}

#[test]
fn req_key_002_a_personality_reset_keeps_the_level() {
    let (mut provisioning, mut vault) = locked_enterprise("wpa3-enterprise");
    let level = provisioning.key_protection();
    {
        use esp32c6_embassy_demo::vault::KeyVault;
        assert!(vault.clear_kek().is_ok());
    }
    provisioning.wipe();
    assert_eq!(provisioning.key_protection(), level);
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    // And the device can be provisioned again, with an enterprise key if the store allows it.
    with_kek(&mut provisioning, &mut vault);
    stage_enterprise(&mut provisioning, "wpa2-enterprise");
    assert!(commit_enterprise(&mut provisioning, &mut vault).is_ok());
}

#[test]
fn req_key_002_debug_output_names_the_level_and_never_a_secret() {
    let mut provisioning = enterprise_ready();
    stage_enterprise(&mut provisioning, "wpa3-enterprise");
    let rendered = format!("{provisioning:?}");
    assert!(rendered.contains("key_protection"), "{rendered}");
    assert!(rendered.contains("kek_ready"), "{rendered}");
    assert!(!rendered.contains(pki::PASSPHRASE), "{rendered}");
    let personal = locked();
    assert!(format!("{personal:?}").contains("key_protection"));
}
