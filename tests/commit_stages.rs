//! Unit tests: the commit in stages - `begin_commit`, `PreparedCommit::step`, `commit_prepared` - that
//! lets the firmware yield to the Embassy executor between slices of the key decryption
//! (REQ-EMB-001, REQ-EMB-002).
mod common;

use common::vault::FakeVault;
use common::{
    IDENTITY, SSID, commit_enterprise, enterprise_ready, enterprise_staged, passphrase, pki,
    sealed_record, stage_all, stage_text, with_kek,
};
use esp32c6_embassy_demo::config::{CommitError, ConfigError, ConfigField, ProvisioningState};

fn stepped(provisioning: &mut esp32c6_embassy_demo::config::Provisioning, vault: &mut FakeVault) {
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the staged values are valid");
    };
    let mut slices = 0u32;
    while !prepared.step(64) {
        slices += 1;
    }
    assert!(slices > 0);
    assert!(
        provisioning
            .commit_prepared(vault, prepared, |_| Ok::<(), ()>(()))
            .is_ok()
    );
}

#[test]
fn req_emb_002_a_stepped_commit_gives_the_same_record_as_the_one_shot_commit() {
    let (mut one_shot, mut vault_a) = enterprise_staged("wpa3-enterprise");
    let (mut in_slices, mut vault_b) = enterprise_staged("wpa3-enterprise");
    assert!(commit_enterprise(&mut one_shot, &mut vault_a).is_ok());
    stepped(&mut in_slices, &mut vault_b);
    assert_eq!(in_slices.state(), ProvisioningState::Locked);
    assert_eq!(sealed_record(&in_slices), sealed_record(&one_shot));
    assert_eq!(in_slices.config(), one_shot.config());
}

#[test]
fn req_emb_002_a_personal_commit_has_nothing_to_compute() {
    let mut provisioning = esp32c6_embassy_demo::config::Provisioning::new();
    stage_all(&mut provisioning);
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the staged values are valid");
    };
    assert!(!prepared.is_enterprise());
    assert_eq!(prepared.remaining_iterations(), 0);
    assert!(prepared.step(1));
    assert!(
        provisioning
            .commit_prepared(&mut FakeVault::new(), prepared, |_| Ok::<(), ()>(()))
            .is_ok()
    );
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_emb_002_the_enterprise_commit_reports_the_work_still_to_do() {
    let (provisioning, _vault) = enterprise_staged("wpa2-enterprise");
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the staged values are valid");
    };
    assert!(prepared.is_enterprise());
    assert_eq!(prepared.remaining_iterations(), 9_999);
    assert!(!prepared.step(100));
    assert_eq!(prepared.remaining_iterations(), 9_899);
}

#[test]
fn req_emb_002_a_dropped_prepared_commit_changes_nothing() {
    let (provisioning, vault) = enterprise_staged("wpa3-enterprise");
    let before = provisioning.clone();
    {
        let Ok(mut prepared) = provisioning.begin_commit() else {
            panic!("the staged values are valid");
        };
        prepared.step(500);
        // A reset or a disconnect abandons the work here.
    }
    assert_eq!(provisioning, before);
    assert_eq!(vault.seals, 0, "nothing was sealed");
    assert!(provisioning.kek_ready(), "the KEK is untouched");
}

#[test]
fn req_emb_002_a_write_between_the_stages_refuses_the_commit() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the staged values are valid");
    };
    prepared.step(u32::MAX);
    // Another write arrives while the key was being decrypted.
    stage_text(&mut provisioning, ConfigField::Ssid, "another-ap");
    let result = provisioning.commit_prepared(&mut vault, prepared, |_| Ok::<(), ()>(()));
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::Incomplete)));
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    assert_eq!(
        vault.seals, 0,
        "the KEK was not used for values that changed"
    );
    assert!(provisioning.kek_ready());
}

#[test]
fn req_emb_002_a_wipe_between_the_stages_refuses_the_commit() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa2-enterprise");
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the staged values are valid");
    };
    prepared.step(u32::MAX);
    provisioning.wipe();
    let result = provisioning.commit_prepared(&mut vault, prepared, |_| Ok::<(), ()>(()));
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::Incomplete)));
    assert_eq!(vault.seals, 0);
    assert!(provisioning.config().is_none());
}

#[test]
fn req_emb_002_an_unfinished_prepared_commit_is_refused() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the staged values are valid");
    };
    prepared.step(10);
    let result = provisioning.commit_prepared(&mut vault, prepared, |_| Ok::<(), ()>(()));
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::Incomplete)));
    assert_eq!(vault.seals, 0);
}

#[test]
fn req_emb_002_a_wrong_passphrase_is_refused_at_the_last_stage_and_costs_nothing() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    stage_text(
        &mut provisioning,
        ConfigField::KeyPassphrase,
        "wrong-passphrase-x",
    );
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the PEM envelope is fine; only the passphrase is wrong");
    };
    prepared.step(u32::MAX);
    let result = provisioning.commit_prepared(&mut vault, prepared, |_| Ok::<(), ()>(()));
    assert_eq!(
        result,
        Err(CommitError::Rejected(ConfigError::KeyPassphrase))
    );
    assert_eq!(
        vault.seals, 0,
        "a refusal before the vault must not use the KEK"
    );
    assert!(provisioning.kek_ready());
    // The client corrects it and commits again on the same KEK.
    stage_text(
        &mut provisioning,
        ConfigField::KeyPassphrase,
        pki::PASSPHRASE,
    );
    stepped(&mut provisioning, &mut vault);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_emb_002_begin_commit_reports_what_prepare_commit_reports() {
    let mut provisioning = enterprise_ready();
    assert_eq!(
        provisioning.begin_commit().err(),
        Some(ConfigError::Incomplete)
    );
    let mut vault = FakeVault::new();
    with_kek(&mut provisioning, &mut vault);
    stage_text(&mut provisioning, ConfigField::Mode, "wpa3-enterprise");
    stage_text(&mut provisioning, ConfigField::Password, &passphrase(12));
    assert_eq!(
        provisioning.begin_commit().err(),
        Some(ConfigError::CredentialMix)
    );
}

#[test]
fn req_emb_002_the_generation_moves_with_every_change_and_only_then() {
    let mut provisioning = enterprise_ready();
    let mut vault = FakeVault::new();
    let start = provisioning.generation();
    stage_text(&mut provisioning, ConfigField::Ssid, SSID);
    let after_stage = provisioning.generation();
    assert_ne!(after_stage, start);
    // The same value again is not a change.
    stage_text(&mut provisioning, ConfigField::Ssid, SSID);
    assert_eq!(provisioning.generation(), after_stage);
    // A refused write is not a change.
    assert!(
        provisioning
            .stage(ConfigField::Ssid, &[0xff, 0xfe])
            .is_err()
    );
    assert_eq!(provisioning.generation(), after_stage);
    stage_text(&mut provisioning, ConfigField::Mode, "wpa3-enterprise");
    let before_kek = provisioning.generation();
    with_kek(&mut provisioning, &mut vault);
    assert_ne!(provisioning.generation(), before_kek);
    let before_discard = provisioning.generation();
    assert!(provisioning.discard_kek(&mut vault));
    assert_ne!(provisioning.generation(), before_discard);
    let before_clear = provisioning.generation();
    assert!(provisioning.clear_staged());
    assert_ne!(provisioning.generation(), before_clear);
    let before_wipe = provisioning.generation();
    provisioning.wipe();
    assert_ne!(provisioning.generation(), before_wipe);
    let _ = IDENTITY;
}
