//! Unit tests: the factory-reset button-hold timer (REQ-SEC-008, REQ-SEC-014).

use esp32c6_freertos_demo::contract::{HMI_PERIOD_MS, RESET_HOLD_MS, RESET_HOLD_STEP_MAX_MS};
use esp32c6_freertos_demo::reset::HoldTimer;

#[test]
fn req_sec_008_hold_fires_exactly_once_when_the_threshold_is_reached() {
    let mut timer = HoldTimer::new(3_000);
    assert!(!timer.update(true, 500));
    assert!(!timer.update(true, 500));
    assert!(!timer.update(true, 500));
    assert!(!timer.update(true, 500));
    assert!(!timer.update(true, 500));
    assert!(timer.update(true, 500));
    assert_eq!(timer.held_ms(), 3_000);
    // Still held: no second trigger.
    assert!(!timer.update(true, 500));
    assert!(!timer.update(true, 500));
}

#[test]
fn req_sec_008_release_resets_progress_and_rearms() {
    let mut timer = HoldTimer::new(2_000);
    assert!(!timer.update(true, 1_000));
    assert!(!timer.update(false, 500));
    assert_eq!(timer.held_ms(), 0);
    assert!(!timer.update(true, 1_000));
    assert!(timer.update(true, 1_000));
    assert!(!timer.update(false, 500));
    assert!(!timer.update(true, 1_000));
    assert!(timer.update(true, 1_000));
}

#[test]
fn req_sec_008_a_stalled_loop_cannot_turn_a_tap_into_a_hold() {
    let mut timer = HoldTimer::new(RESET_HOLD_MS);
    // One sample after a very long stall credits only one step.
    assert!(!timer.update(true, 60_000));
    assert_eq!(timer.held_ms(), RESET_HOLD_STEP_MAX_MS);
    assert!(!timer.update(true, u32::MAX));
    assert_eq!(timer.held_ms(), 2 * RESET_HOLD_STEP_MAX_MS);
}

#[test]
fn req_sec_008_the_contract_threshold_is_a_deliberate_long_press() {
    assert_eq!(RESET_HOLD_MS, 10_000);
    let mut timer = HoldTimer::new(RESET_HOLD_MS);
    let mut fired_at = None;
    for step in 1..=40u32 {
        if timer.update(true, 500) {
            fired_at = Some(step * 500);
            break;
        }
    }
    assert_eq!(fired_at, Some(RESET_HOLD_MS));
}

#[test]
fn req_sec_014_the_hmi_sampling_period_reaches_the_threshold_in_ten_seconds() {
    // The dedicated HMI task samples every HMI_PERIOD_MS, far below the per-sample credit cap, so
    // a real 10 s hold is counted in full.
    assert!(HMI_PERIOD_MS <= RESET_HOLD_STEP_MAX_MS);
    let mut timer = HoldTimer::new(RESET_HOLD_MS);
    let samples = RESET_HOLD_MS / HMI_PERIOD_MS;
    let mut fired_at = None;
    for sample in 1..=samples + 5 {
        if timer.update(true, HMI_PERIOD_MS) {
            fired_at = Some(sample);
            break;
        }
    }
    assert_eq!(fired_at, Some(samples));
}

#[test]
fn req_sec_014_a_blocked_main_loop_is_not_in_the_sampling_path() {
    // Had the button been sampled by a loop that stalls for 10 s per iteration (a telemetry
    // timeout), the per-sample cap would credit 1 s per sample and a 10 s hold would need 100 s.
    let mut timer = HoldTimer::new(RESET_HOLD_MS);
    let mut fired = false;
    for _ in 0..10 {
        fired |= timer.update(true, 10_000);
    }
    assert!(fired, "ten capped samples credit exactly 10 s");
    let mut slow = HoldTimer::new(RESET_HOLD_MS);
    assert!(!slow.update(true, 10_000));
    assert_eq!(slow.held_ms(), RESET_HOLD_STEP_MAX_MS);
}
