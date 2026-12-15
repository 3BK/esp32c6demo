//! Unit tests: the write-once provisioning lifecycle
//! (REQ-PROV-004 to REQ-PROV-012, REQ-SEC-001, REQ-SEC-013).

mod common;

use common::{HTTPS_URL, SSID, hex_psk, locked, passphrase, stage_all};
use esp32c6_embassy_demo::config::{
    CommitError, CommitReadiness, ConfigError, ConfigField, Provisioning, ProvisioningState,
    UpdateOutcome, WifiMode, is_commit_command, stored_matches,
};
use esp32c6_embassy_demo::contract::MAX_WRITE_BYTES;

// --- Rejected writes leave the state untouched (REQ-PROV-004) -----------------------------

#[test]
fn req_prov_004_oversized_payload_is_rejected_without_state_change() {
    let mut provisioning = Provisioning::new();
    let before = provisioning.clone();
    let payload = vec![b'a'; MAX_WRITE_BYTES + 1];
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, &payload),
        Err(ConfigError::PayloadTooLarge)
    );
    assert_eq!(provisioning, before);
}

#[test]
fn req_prov_004_non_utf8_payload_is_rejected_without_state_change() {
    let mut provisioning = Provisioning::new();
    let before = provisioning.clone();
    assert_eq!(
        provisioning.stage(ConfigField::TelemetryUrl, &[0xff, 0xfe, 0xfd]),
        Err(ConfigError::NotUtf8)
    );
    assert_eq!(provisioning, before);
}

#[test]
fn req_prov_004_invalid_values_are_rejected_without_state_change() {
    let mut provisioning = Provisioning::new();
    let before = provisioning.clone();
    let too_long_ssid = "s".repeat(33);
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, too_long_ssid.as_bytes()),
        Err(ConfigError::SsidTooLong)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Password, b"short"),
        Err(ConfigError::PassphraseLength)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Mode, b"wpa1"),
        Err(ConfigError::ModeInvalid)
    );
    assert_eq!(
        provisioning.stage(ConfigField::TelemetryUrl, b"ftp://telemetry.example.test/"),
        Err(ConfigError::UrlScheme)
    );
    assert_eq!(provisioning, before);
}

// --- Staging (REQ-PROV-005) ---------------------------------------------------------------

#[test]
fn req_prov_005_staging_reports_changed_and_unchanged() {
    let mut provisioning = Provisioning::new();
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, b"  lab-ap\r\n"),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, SSID.as_bytes()),
        Ok(UpdateOutcome::Unchanged)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Mode, b"wpa2"),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Mode, b"WPA2"),
        Ok(UpdateOutcome::Unchanged)
    );
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

#[test]
fn req_prov_005_staged_values_can_be_corrected_before_commit() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, b"corrected-ap"),
        Ok(UpdateOutcome::Changed)
    );
    assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok());
    assert_eq!(
        provisioning.config().map(|c| c.ssid.as_str()),
        Some("corrected-ap")
    );
}

#[test]
fn req_prov_005_empty_ssid_and_url_clear_the_staged_value() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert!(provisioning.missing_fields().is_empty());
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, b""),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(
        provisioning.stage(ConfigField::TelemetryUrl, b""),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(
        provisioning.missing_fields(),
        vec![ConfigField::Ssid, ConfigField::TelemetryUrl]
    );
}

// --- Loading from storage (REQ-PROV-006) ----------------------------------------------------

#[test]
fn req_prov_006_marker_absent_means_unprovisioned_and_stale_values_are_ignored() {
    let password = passphrase(12);
    let provisioning = Provisioning::from_stored(
        false,
        Some(SSID),
        Some(password.as_str()),
        Some("wpa3"),
        Some(HTTPS_URL),
    );
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    assert!(provisioning.config().is_none());
    assert_eq!(provisioning, Provisioning::new());
}

#[test]
fn req_prov_006_stored_values_with_marker_are_locked() {
    let password = passphrase(12);
    let provisioning = Provisioning::from_stored(
        true,
        Some(SSID),
        Some(password.as_str()),
        Some("wpa2"),
        Some(HTTPS_URL),
    );
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    let config = provisioning.config();
    assert_eq!(config.map(|c| c.ssid.as_str()), Some(SSID));
    assert_eq!(config.map(|c| c.password.expose()), Some(password.as_str()));
    assert_eq!(config.map(|c| c.mode), Some(WifiMode::Wpa2));
    assert_eq!(config.map(|c| c.telemetry_url.as_str()), Some(HTTPS_URL));
}

#[test]
fn req_prov_006_marker_with_missing_or_invalid_values_is_faulted() {
    let owned = passphrase(12);
    let good = Some(owned.as_str());
    let cases: [(Option<&str>, Option<&str>, Option<&str>, Option<&str>); 7] = [
        (None, good, Some("wpa3"), Some(HTTPS_URL)),
        (Some(SSID), None, Some("wpa3"), Some(HTTPS_URL)),
        (Some(SSID), good, None, Some(HTTPS_URL)),
        (Some(SSID), good, Some("wpa3"), None),
        (Some(SSID), Some("short"), Some("wpa3"), Some(HTTPS_URL)),
        (Some(SSID), good, Some("wpa1"), Some(HTTPS_URL)),
        (
            Some(SSID),
            good,
            Some("wpa3"),
            Some("ftp://telemetry.example.test/"),
        ),
    ];
    for (ssid, password, mode, url) in cases {
        let provisioning = Provisioning::from_stored(true, ssid, password, mode, url);
        assert_eq!(
            provisioning.state(),
            ProvisioningState::Faulted,
            "{ssid:?} {mode:?} {url:?}"
        );
        assert!(provisioning.config().is_none());
    }
}

// --- Wi-Fi mode (REQ-PROV-007) --------------------------------------------------------------

#[test]
fn req_prov_007_default_mode_is_wpa3() {
    let provisioning = locked();
    assert_eq!(provisioning.config().map(|c| c.mode), Some(WifiMode::Wpa3));
}

#[test]
fn req_prov_007_wpa2_must_be_chosen_explicitly() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert_eq!(
        provisioning.stage(ConfigField::Mode, b"wpa2"),
        Ok(UpdateOutcome::Changed)
    );
    assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok());
    assert_eq!(provisioning.config().map(|c| c.mode), Some(WifiMode::Wpa2));
}

#[test]
fn req_prov_007_wpa3_rejects_a_hex_key_at_commit_but_wpa2_accepts_it() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert_eq!(
        provisioning.stage(ConfigField::Password, hex_psk().as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    // The default mode is WPA3: the cross-field rule is enforced at commit.
    assert_eq!(
        provisioning.prepare_commit(),
        Err(ConfigError::Wpa3Passphrase)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Mode, b"wpa2"),
        Ok(UpdateOutcome::Changed)
    );
    assert!(provisioning.prepare_commit().is_ok());
}

// --- Commit (REQ-PROV-008) -------------------------------------------------------------------

#[test]
fn req_prov_008_commit_requires_all_fields() {
    let mut provisioning = Provisioning::new();
    assert_eq!(provisioning.prepare_commit(), Err(ConfigError::Incomplete));
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, SSID.as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(provisioning.prepare_commit(), Err(ConfigError::Incomplete));
    assert_eq!(
        provisioning.missing_fields(),
        vec![ConfigField::Password, ConfigField::TelemetryUrl]
    );
    let result = provisioning.commit(|_| Ok::<(), ()>(()));
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::Incomplete)));
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

#[test]
fn req_prov_008_commit_persists_before_locking() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    let mut persisted = None;
    let result = provisioning.commit(|config| {
        persisted = Some(config.clone());
        Ok::<(), ()>(())
    });
    assert_eq!(result, Ok(()));
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    assert_eq!(persisted.as_ref(), provisioning.config());
}

#[test]
fn req_prov_008_persist_failure_leaves_device_unprovisioned_and_retryable() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    let result = provisioning.commit(|_| Err("flash write failed"));
    assert_eq!(result, Err(CommitError::Persist("flash write failed")));
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    assert!(provisioning.config().is_none());
    // The staged values survive, so the client can simply commit again.
    assert!(provisioning.commit(|_| Ok::<(), &str>(())).is_ok());
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_prov_008_invalid_commit_never_calls_persist() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert_eq!(
        provisioning.stage(ConfigField::Password, hex_psk().as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    let mut calls = 0;
    let result = provisioning.commit(|_| {
        calls += 1;
        Ok::<(), ()>(())
    });
    assert_eq!(
        result,
        Err(CommitError::Rejected(ConfigError::Wpa3Passphrase))
    );
    assert_eq!(calls, 0);
}

#[test]
fn req_prov_008_commit_command_is_exact() {
    assert!(is_commit_command(b"commit"));
    let bad_inputs: [&[u8]; 6] = [
        b"",
        b"Commit",
        b"commit\n",
        b" commit",
        b"commit ",
        b"commits",
    ];
    for bad in bad_inputs {
        assert!(!is_commit_command(bad), "{bad:?}");
    }
}

// --- Write-once (REQ-PROV-009) ---------------------------------------------------------------

#[test]
fn req_prov_009_locked_device_rejects_all_writes_and_keeps_its_configuration() {
    let mut provisioning = locked();
    let before = provisioning.clone();
    // Explicit pairs rather than a `match` on the field: ConfigField has more variants than these
    // four (the enterprise ones), and a match without them does not compile.
    let attempts: [(ConfigField, &[u8]); 4] = [
        (ConfigField::Ssid, b"another-ap"),
        (ConfigField::Password, b"another-passphrase"),
        (ConfigField::Mode, b"wpa2"),
        (
            ConfigField::TelemetryUrl,
            b"https://other.example.test/ingest",
        ),
    ];
    for (field, value) in attempts {
        // Even a valid value, and even the value already stored, is refused.
        assert_eq!(
            provisioning.stage(field, value),
            Err(ConfigError::Locked),
            "{field:?}"
        );
    }
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, SSID.as_bytes()),
        Err(ConfigError::Locked)
    );
    assert_eq!(provisioning, before);
}

#[test]
fn req_prov_009_locked_device_rejects_a_second_commit() {
    let mut provisioning = locked();
    let before = provisioning.clone();
    let mut calls = 0;
    let result = provisioning.commit(|_| {
        calls += 1;
        Ok::<(), ()>(())
    });
    assert_eq!(result, Err(CommitError::Rejected(ConfigError::Locked)));
    assert_eq!(calls, 0);
    assert_eq!(provisioning, before);
}

#[test]
fn req_prov_009_faulted_device_rejects_writes_and_commit() {
    let mut provisioning = Provisioning::from_stored(true, None, None, None, None);
    assert_eq!(provisioning.state(), ProvisioningState::Faulted);
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, SSID.as_bytes()),
        Err(ConfigError::Faulted)
    );
    assert_eq!(
        provisioning.commit(|_| Ok::<(), ()>(())),
        Err(CommitError::Rejected(ConfigError::Faulted))
    );
}

#[test]
fn req_prov_009_a_reload_from_storage_stays_locked() {
    // A reboot reads the marker back: it must not return to the unprovisioned state.
    let password = passphrase(12);
    let provisioning = Provisioning::from_stored(
        true,
        Some(SSID),
        Some(password.as_str()),
        Some("wpa3"),
        Some(HTTPS_URL),
    );
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

// --- Secrets stay out of logs (REQ-SEC-001) -----------------------------------------------------

#[test]
fn req_sec_001_debug_output_redacts_secrets() {
    let secret = passphrase(12);
    let mut provisioning = Provisioning::new();
    for (field, value) in [
        (ConfigField::Ssid, SSID.as_bytes()),
        (ConfigField::Password, secret.as_bytes()),
        (
            ConfigField::TelemetryUrl,
            &b"https://telemetry.example.test/ingest?token=abc123"[..],
        ),
    ] {
        assert!(provisioning.stage(field, value).is_ok());
    }
    let staged = format!("{provisioning:?}");
    assert!(!staged.contains(&secret), "{staged}");
    assert!(!staged.contains("abc123"), "{staged}");

    assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok());
    let committed = format!("{provisioning:?} {:?}", provisioning.config());
    assert!(!committed.contains(&secret), "{committed}");
    assert!(!committed.contains("abc123"), "{committed}");
    assert!(committed.contains("<redacted>"), "{committed}");
    assert!(
        committed.contains("https://telemetry.example.test/..."),
        "{committed}"
    );
}

// --- Staged values do not survive a connection change (REQ-PROV-010) ----------------------------

#[test]
fn req_prov_010_clear_staged_discards_everything_before_commit() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert!(provisioning.clear_staged());
    assert_eq!(
        provisioning.missing_fields(),
        vec![
            ConfigField::Ssid,
            ConfigField::Password,
            ConfigField::TelemetryUrl
        ]
    );
    // Nothing left to clear the second time.
    assert!(!provisioning.clear_staged());
    assert_eq!(
        provisioning.commit(|_| Ok::<(), ()>(())),
        Err(CommitError::Rejected(ConfigError::Incomplete))
    );
}

#[test]
fn req_prov_010_clear_staged_has_no_effect_once_locked() {
    let mut provisioning = locked();
    let before = provisioning.clone();
    assert!(!provisioning.clear_staged());
    assert_eq!(provisioning, before);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_prov_010_a_commit_after_reconnecting_needs_fresh_values() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    // The client disconnects; a different client connects and writes only the SSID.
    assert!(provisioning.clear_staged());
    assert_eq!(
        provisioning.stage(ConfigField::Ssid, SSID.as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(provisioning.prepare_commit(), Err(ConfigError::Incomplete));
}

// --- Commit readiness is visible before committing (REQ-PROV-011) ---------------------------------

#[test]
fn req_prov_011_readiness_tracks_the_staged_values() {
    let mut provisioning = Provisioning::new();
    assert_eq!(
        provisioning.readiness(),
        CommitReadiness::Missing(vec![
            ConfigField::Ssid,
            ConfigField::Password,
            ConfigField::TelemetryUrl
        ])
    );
    stage_all(&mut provisioning);
    assert_eq!(provisioning.readiness(), CommitReadiness::Ready);
}

#[test]
fn req_prov_011_readiness_reports_inconsistent_values() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    assert_eq!(
        provisioning.stage(ConfigField::Password, hex_psk().as_bytes()),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(
        provisioning.readiness(),
        CommitReadiness::Invalid(ConfigError::Wpa3Passphrase)
    );
    assert_eq!(
        provisioning.stage(ConfigField::Mode, b"wpa2"),
        Ok(UpdateOutcome::Changed)
    );
    assert_eq!(provisioning.readiness(), CommitReadiness::Ready);
}

#[test]
fn req_prov_011_readiness_is_closed_once_locked_or_faulted() {
    assert_eq!(locked().readiness(), CommitReadiness::Closed);
    let faulted = Provisioning::from_stored(true, None, None, None, None);
    assert_eq!(faulted.readiness(), CommitReadiness::Closed);
}

// --- Persisting is verified before locking (REQ-PROV-012) -----------------------------------------

#[test]
fn req_prov_012_stored_values_match_only_when_identical() {
    let provisioning = locked();
    let Some(config) = provisioning.config() else {
        panic!("a committed device must have a configuration");
    };
    let password = passphrase(12);
    assert!(stored_matches(
        config,
        Some(SSID),
        Some(password.as_str()),
        Some("wpa3"),
        Some(HTTPS_URL)
    ));
    let other_password = passphrase(13);
    assert!(!stored_matches(
        config,
        Some(SSID),
        Some(other_password.as_str()),
        Some("wpa3"),
        Some(HTTPS_URL)
    ));
    assert!(!stored_matches(
        config,
        Some(SSID),
        Some(password.as_str()),
        Some("wpa2"),
        Some(HTTPS_URL)
    ));
    assert!(!stored_matches(
        config,
        Some("other-ap"),
        Some(password.as_str()),
        Some("wpa3"),
        Some(HTTPS_URL)
    ));
}

#[test]
fn req_prov_012_missing_or_invalid_stored_values_never_match() {
    let provisioning = locked();
    let Some(config) = provisioning.config() else {
        panic!("a committed device must have a configuration");
    };
    let password = passphrase(12);
    assert!(!stored_matches(
        config,
        None,
        Some(password.as_str()),
        Some("wpa3"),
        Some(HTTPS_URL)
    ));
    assert!(!stored_matches(
        config,
        Some(SSID),
        None,
        Some("wpa3"),
        Some(HTTPS_URL)
    ));
    assert!(!stored_matches(
        config,
        Some(SSID),
        Some(password.as_str()),
        None,
        Some(HTTPS_URL)
    ));
    assert!(!stored_matches(
        config,
        Some(SSID),
        Some(password.as_str()),
        Some("wpa3"),
        None
    ));
    assert!(!stored_matches(
        config,
        Some(SSID),
        Some("short"),
        Some("wpa3"),
        Some(HTTPS_URL)
    ));
}

// --- Factory reset of the in-memory state (REQ-SEC-013) ---------------------------------------------

#[test]
fn req_sec_013_wipe_returns_a_locked_device_to_unprovisioned() {
    let mut provisioning = locked();
    provisioning.wipe();
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    assert!(provisioning.config().is_none());
    // After a wipe the device can be provisioned again.
    stage_all(&mut provisioning);
    assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok());
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_sec_013_wipe_clears_staged_values_and_a_faulted_state() {
    let mut provisioning = Provisioning::new();
    stage_all(&mut provisioning);
    provisioning.wipe();
    assert_eq!(provisioning.missing_fields().len(), 3);

    let mut faulted = Provisioning::from_stored(true, None, None, None, None);
    assert_eq!(faulted.state(), ProvisioningState::Faulted);
    faulted.wipe();
    assert_eq!(faulted.state(), ProvisioningState::Unprovisioned);
}

// --- Secrets are released once the Wi-Fi session owns its copy (REQ-RAII-006) ------------------------------

#[test]
fn req_raii_006_a_personal_passphrase_is_released_and_the_rest_is_kept() {
    let mut provisioning = locked();
    let Some(before) = provisioning.config().cloned() else {
        panic!("a committed device has a configuration");
    };
    assert!(!before.password.is_empty());
    assert!(provisioning.release_secrets());
    let Some(after) = provisioning.config() else {
        panic!("the configuration must stay");
    };
    assert!(after.password.is_empty());
    assert_eq!(after.ssid, before.ssid);
    assert_eq!(after.mode, before.mode);
    assert_eq!(after.telemetry_url, before.telemetry_url);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
}

#[test]
fn req_raii_006_releasing_twice_does_nothing_the_second_time() {
    let mut provisioning = locked();
    assert!(provisioning.release_secrets());
    assert!(!provisioning.release_secrets());
}

#[test]
fn req_raii_006_nothing_is_released_when_nothing_is_committed() {
    let mut unprovisioned = Provisioning::new();
    stage_all(&mut unprovisioned);
    assert!(!unprovisioned.release_secrets());
    // The staged values are untouched: the device can still be committed.
    assert!(unprovisioned.commit(|_| Ok::<(), ()>(())).is_ok());

    let mut faulted = Provisioning::from_stored(true, None, None, None, None);
    assert!(!faulted.release_secrets());
    assert_eq!(faulted.state(), ProvisioningState::Faulted);
}

#[test]
fn req_raii_006_a_personality_reset_still_works_after_a_release() {
    let mut provisioning = locked();
    assert!(provisioning.release_secrets());
    provisioning.wipe();
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
    stage_all(&mut provisioning);
    assert!(provisioning.commit(|_| Ok::<(), ()>(())).is_ok());
}
