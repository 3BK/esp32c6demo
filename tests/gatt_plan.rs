//! Unit tests: how the firmware decides to handle a write - quickly, or as a stepped commit - and how
//! the outcome of a stepped commit is reported (REQ-EMB-003). The plan must agree with
//! `handle_write_with_vault` wherever that function refuses.
mod common;

use common::vault::FakeVault;
use common::{SECURE, SSID, enterprise_staged, locked, stage_all};
use esp32c6_embassy_demo::config::{CommitError, ConfigError, Provisioning, ProvisioningState};
use esp32c6_embassy_demo::contract::ATT_APP_PERSIST_FAILED;
use esp32c6_embassy_demo::gatt::{
    AttError, Characteristic, LinkSecurity, RejectReason, Rejection, WriteOutcome, WritePlan,
    commit_outcome, config_rejection, handle_write_with_vault, plan_write,
};

fn profile_says(
    provisioning: &mut Provisioning,
    link: LinkSecurity,
    characteristic: Characteristic,
    data: &[u8],
) -> WriteOutcome {
    handle_write_with_vault(
        provisioning,
        &mut FakeVault::new(),
        link,
        characteristic,
        data,
        |_| Ok::<(), ()>(()),
    )
}

#[test]
fn req_emb_003_the_plan_refuses_exactly_what_the_profile_refuses() {
    let weak = LinkSecurity {
        encrypted: true,
        authenticated: false,
        key_size: 16,
    };
    let cases: Vec<(&str, Provisioning, LinkSecurity, Characteristic, &[u8])> = vec![
        (
            "no link security",
            Provisioning::new(),
            LinkSecurity::NONE,
            Characteristic::Ssid,
            &b"x"[..],
        ),
        (
            "not authenticated",
            Provisioning::new(),
            weak,
            Characteristic::Commit,
            &b"commit"[..],
        ),
        (
            "status is read-only",
            Provisioning::new(),
            SECURE,
            Characteristic::Status,
            &b"x"[..],
        ),
        ("locked", locked(), SECURE, Characteristic::Ssid, &b"x"[..]),
        (
            "locked commit",
            locked(),
            SECURE,
            Characteristic::Commit,
            &b"commit"[..],
        ),
        (
            "faulted",
            Provisioning::from_stored(true, None, None, None, None),
            SECURE,
            Characteristic::Ssid,
            &b"x"[..],
        ),
        (
            "bad command",
            Provisioning::new(),
            SECURE,
            Characteristic::Commit,
            &b"Commit"[..],
        ),
    ];
    for (name, mut provisioning, link, characteristic, data) in cases {
        let plan = plan_write(&provisioning, link, characteristic, data);
        let outcome = profile_says(&mut provisioning, link, characteristic, data);
        let WritePlan::Reject(rejection) = plan else {
            panic!("{name}: expected a refusal, got {plan:?}");
        };
        assert_eq!(outcome, WriteOutcome::Rejected(rejection), "{name}");
    }
}

#[test]
fn req_emb_003_a_valid_commit_is_planned_as_a_stepped_commit_and_the_rest_as_quick() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert_eq!(
        plan_write(&provisioning, SECURE, Characteristic::Commit, b"commit"),
        WritePlan::Commit
    );
    for (characteristic, data) in [
        (Characteristic::Ssid, SSID.as_bytes()),
        (Characteristic::Mode, b"wpa2".as_slice()),
        (Characteristic::EnterpriseKek, b"kek-init".as_slice()),
        (
            Characteristic::TelemetryUrl,
            b"https://t.example.test/x".as_slice(),
        ),
        // A wrong kek-init payload is the profile's to refuse: it is a quick write.
        (Characteristic::EnterpriseKek, b"nope".as_slice()),
    ] {
        assert_eq!(
            plan_write(&provisioning, SECURE, characteristic, data),
            WritePlan::Immediate,
            "{characteristic:?}"
        );
    }
}

#[test]
fn req_emb_003_a_planned_commit_ends_as_the_profile_reports_it() {
    let (mut provisioning, mut vault) = enterprise_staged("wpa3-enterprise");
    assert_eq!(
        plan_write(&provisioning, SECURE, Characteristic::Commit, b"commit"),
        WritePlan::Commit
    );
    let Ok(mut prepared) = provisioning.begin_commit() else {
        panic!("the staged values are valid");
    };
    prepared.step(u32::MAX);
    let outcome =
        commit_outcome(provisioning.commit_prepared(&mut vault, prepared, |_| Ok::<(), ()>(())));
    assert_eq!(outcome, WriteOutcome::Committed);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_emb_003_commit_outcomes_map_to_the_same_att_errors_as_the_profile() {
    assert_eq!(commit_outcome::<()>(Ok(())), WriteOutcome::Committed);
    assert_eq!(
        commit_outcome::<()>(Err(CommitError::Persist(()))),
        WriteOutcome::Rejected(Rejection {
            att: AttError(ATT_APP_PERSIST_FAILED),
            reason: RejectReason::PersistFailed,
        })
    );
    for error in [
        ConfigError::Incomplete,
        ConfigError::KeyPassphrase,
        ConfigError::Vault,
        ConfigError::KeyCertMismatch,
        ConfigError::Locked,
    ] {
        let expected = WriteOutcome::Rejected(Rejection {
            att: AttError(error.att_code()),
            reason: RejectReason::Config(error),
        });
        assert_eq!(
            commit_outcome::<()>(Err(CommitError::Rejected(error))),
            expected,
            "{error:?}"
        );
        assert_eq!(config_rejection(error), expected, "{error:?}");
    }
}
