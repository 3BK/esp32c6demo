//! Unit tests: the factory-reset button-hold timer (REQ-SEC-008).

use esp32c6_freertos_demo::contract::{RESET_HOLD_MS, RESET_HOLD_STEP_MAX_MS};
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
