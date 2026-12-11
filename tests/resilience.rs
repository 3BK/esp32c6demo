//! Unit tests: pairing lock-out and reconnect back-off (REQ-SEC-010, REQ-REL-001).

use esp32c6_freertos_demo::contract::{
    MAX_PAIRING_FAILURES, PAIRING_LOCKOUT_BASE_MS, PAIRING_LOCKOUT_MAX_MS, RECONNECT_BASE_MS,
    RECONNECT_MAX_MS,
};
use esp32c6_freertos_demo::guard::{Backoff, GuardEvent, PairingGuard};

// --- Pairing lock-out (REQ-SEC-010) -----------------------------------------------------------------

#[test]
fn req_sec_010_a_new_guard_allows_advertising() {
    let guard = PairingGuard::new();
    assert!(guard.advertising_allowed(0));
    assert!(!guard.is_locked_out(0));
    assert_eq!(guard.remaining_ms(0), 0);
    assert_eq!(PairingGuard::default(), guard);
}

#[test]
fn req_sec_010_failures_below_the_limit_do_not_lock_out() {
    let mut guard = PairingGuard::new();
    for attempt in 1..MAX_PAIRING_FAILURES {
        assert_eq!(
            guard.record_failure(1_000),
            GuardEvent::None,
            "attempt {attempt}"
        );
        assert!(guard.advertising_allowed(1_000));
    }
    assert_eq!(guard.consecutive_failures(), MAX_PAIRING_FAILURES - 1);
}

#[test]
fn req_sec_010_the_limit_starts_a_lockout_of_the_base_duration() {
    let mut guard = PairingGuard::new();
    let mut event = GuardEvent::None;
    for _ in 0..MAX_PAIRING_FAILURES {
        event = guard.record_failure(10_000);
    }
    assert_eq!(
        event,
        GuardEvent::LockoutStarted {
            duration_ms: PAIRING_LOCKOUT_BASE_MS
        }
    );
    assert!(!guard.advertising_allowed(10_000));
    assert_eq!(guard.remaining_ms(10_000), PAIRING_LOCKOUT_BASE_MS);
    assert!(!guard.advertising_allowed(10_000 + PAIRING_LOCKOUT_BASE_MS - 1));
    assert!(guard.advertising_allowed(10_000 + PAIRING_LOCKOUT_BASE_MS));
    assert_eq!(guard.consecutive_failures(), 0);
}

#[test]
fn req_sec_010_lockouts_double_until_the_maximum() {
    let mut guard = PairingGuard::new();
    let mut now = 0u64;
    let mut durations = Vec::new();
    for _ in 0..7 {
        let mut event = GuardEvent::None;
        for _ in 0..MAX_PAIRING_FAILURES {
            event = guard.record_failure(now);
        }
        let GuardEvent::LockoutStarted { duration_ms } = event else {
            panic!("expected a lock-out");
        };
        durations.push(duration_ms);
        now += duration_ms;
    }
    assert_eq!(
        durations,
        vec![60_000, 120_000, 240_000, 480_000, 900_000, 900_000, 900_000]
    );
    assert!(durations.iter().all(|&d| d <= PAIRING_LOCKOUT_MAX_MS));
}

#[test]
fn req_sec_010_failures_during_a_lockout_are_ignored() {
    let mut guard = PairingGuard::new();
    for _ in 0..MAX_PAIRING_FAILURES {
        guard.record_failure(0);
    }
    for _ in 0..20 {
        assert_eq!(guard.record_failure(1_000), GuardEvent::None);
    }
    assert_eq!(guard.consecutive_failures(), 0);
    // The lock-out was not extended.
    assert!(guard.advertising_allowed(PAIRING_LOCKOUT_BASE_MS));
}

#[test]
fn req_sec_010_a_secure_pairing_resets_everything() {
    let mut guard = PairingGuard::new();
    for _ in 0..(MAX_PAIRING_FAILURES - 1) {
        guard.record_failure(0);
    }
    guard.record_success();
    assert_eq!(guard.consecutive_failures(), 0);

    // After a reset the next lock-out is the base duration again, not a doubled one.
    let mut event = GuardEvent::None;
    for _ in 0..MAX_PAIRING_FAILURES {
        event = guard.record_failure(0);
    }
    assert_eq!(
        event,
        GuardEvent::LockoutStarted {
            duration_ms: PAIRING_LOCKOUT_BASE_MS
        }
    );
}

#[test]
fn req_sec_010_success_ends_an_earlier_lockout_history() {
    let mut guard = PairingGuard::new();
    for _ in 0..MAX_PAIRING_FAILURES {
        guard.record_failure(0);
    }
    guard.record_success();
    assert!(guard.advertising_allowed(1));
    assert_eq!(guard, PairingGuard::new());
}

// --- Reconnect back-off (REQ-REL-001) ----------------------------------------------------------------

#[test]
fn req_rel_001_the_first_attempt_is_allowed_immediately() {
    let backoff = Backoff::new(5_000, 300_000);
    assert!(backoff.ready(0));
    assert_eq!(backoff.failures(), 0);
}

#[test]
fn req_rel_001_each_failure_doubles_the_delay_up_to_the_maximum() {
    let mut backoff = Backoff::new(5_000, 300_000);
    let mut now = 1_000u64;
    let mut delays = Vec::new();
    for _ in 0..8 {
        let delay = backoff.on_failure(now);
        assert!(!backoff.ready(now + delay - 1));
        assert!(backoff.ready(now + delay));
        delays.push(delay);
        now += delay;
    }
    assert_eq!(
        delays,
        vec![
            5_000, 10_000, 20_000, 40_000, 80_000, 160_000, 300_000, 300_000
        ]
    );
}

#[test]
fn req_rel_001_success_starts_the_delay_over() {
    let mut backoff = Backoff::new(5_000, 300_000);
    backoff.on_failure(0);
    backoff.on_failure(5_000);
    backoff.on_success();
    assert!(backoff.ready(0));
    assert_eq!(backoff.failures(), 0);
    assert_eq!(backoff.on_failure(0), 5_000);
}

#[test]
fn req_rel_001_a_very_long_outage_cannot_overflow_the_delay() {
    let mut backoff = Backoff::new(5_000, 300_000);
    let mut last = 0;
    for step in 0..1_000u64 {
        last = backoff.on_failure(step * 300_000);
    }
    assert_eq!(last, 300_000);
    assert_eq!(backoff.failures(), 1_000);
}

#[test]
fn req_rel_001_the_firmware_policy_uses_the_contract_constants() {
    let mut backoff = Backoff::for_reconnect();
    assert_eq!(backoff.on_failure(0), RECONNECT_BASE_MS);
    for _ in 0..30 {
        backoff.on_failure(0);
    }
    assert_eq!(backoff.on_failure(0), RECONNECT_MAX_MS);
}
