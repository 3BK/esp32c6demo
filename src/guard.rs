//! Pairing lock-out and Wi-Fi reconnect back-off: two small, pure timers (REQ-SEC-010,
//! REQ-REL-001). Time is passed in as milliseconds since boot, so both are host-testable.

use crate::contract::{
    MAX_PAIRING_FAILURES, PAIRING_LOCKOUT_BASE_MS, PAIRING_LOCKOUT_MAX_MS, RECONNECT_BASE_MS,
    RECONNECT_MAX_MS,
};

/// Largest shift applied to a base delay, so `base << n` cannot overflow.
const MAX_SHIFT: u32 = 16;

fn doubled(base_ms: u64, steps: u32, max_ms: u64) -> u64 {
    base_ms
        .saturating_mul(1u64 << steps.min(MAX_SHIFT))
        .min(max_ms)
}

/// Result of recording a failed pairing attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardEvent {
    None,
    /// Advertising must stop for `duration_ms`; the pairing passkey should be rotated.
    LockoutStarted {
        duration_ms: u64,
    },
}

/// Limits repeated pairing attempts. After `MAX_PAIRING_FAILURES` consecutive failures the device
/// stops advertising for a lock-out that doubles each time (up to a maximum). A completed secure
/// pairing resets everything. State lives in RAM only, so a reboot (or power cycle) clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PairingGuard {
    failures: u32,
    lockouts: u32,
    locked_until_ms: Option<u64>,
}

impl PairingGuard {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            failures: 0,
            lockouts: 0,
            locked_until_ms: None,
        }
    }

    /// True when a lock-out is in force at `now_ms`.
    #[must_use]
    pub fn is_locked_out(&self, now_ms: u64) -> bool {
        self.locked_until_ms.is_some_and(|until| now_ms < until)
    }

    /// Whether the device may advertise at `now_ms`.
    #[must_use]
    pub fn advertising_allowed(&self, now_ms: u64) -> bool {
        !self.is_locked_out(now_ms)
    }

    /// Milliseconds until advertising may resume (0 when not locked out).
    #[must_use]
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.locked_until_ms
            .map_or(0, |until| until.saturating_sub(now_ms))
    }

    /// Record a pairing attempt that did not end in an encrypted, authenticated link.
    pub fn record_failure(&mut self, now_ms: u64) -> GuardEvent {
        if self.is_locked_out(now_ms) {
            return GuardEvent::None;
        }
        self.failures = self.failures.saturating_add(1);
        if self.failures < MAX_PAIRING_FAILURES {
            return GuardEvent::None;
        }
        let duration_ms = doubled(
            PAIRING_LOCKOUT_BASE_MS,
            self.lockouts,
            PAIRING_LOCKOUT_MAX_MS,
        );
        self.lockouts = self.lockouts.saturating_add(1);
        self.failures = 0;
        self.locked_until_ms = Some(now_ms.saturating_add(duration_ms));
        GuardEvent::LockoutStarted { duration_ms }
    }

    /// Record a completed secure pairing: all counters and any lock-out are cleared.
    pub fn record_success(&mut self) {
        *self = Self::new();
    }

    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.failures
    }
}

/// Exponential back-off for repeated attempts (Wi-Fi reconnects).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    base_ms: u64,
    max_ms: u64,
    failures: u32,
    next_attempt_ms: u64,
}

impl Backoff {
    #[must_use]
    pub const fn new(base_ms: u64, max_ms: u64) -> Self {
        Self {
            base_ms,
            max_ms,
            failures: 0,
            next_attempt_ms: 0,
        }
    }

    /// The reconnect policy of the firmware.
    #[must_use]
    pub const fn for_reconnect() -> Self {
        Self::new(RECONNECT_BASE_MS, RECONNECT_MAX_MS)
    }

    /// True when an attempt may be made at `now_ms`.
    #[must_use]
    pub const fn ready(&self, now_ms: u64) -> bool {
        now_ms >= self.next_attempt_ms
    }

    /// Record a failed attempt; returns the delay before the next one.
    pub fn on_failure(&mut self, now_ms: u64) -> u64 {
        let delay_ms = doubled(self.base_ms, self.failures, self.max_ms);
        self.failures = self.failures.saturating_add(1);
        self.next_attempt_ms = now_ms.saturating_add(delay_ms);
        delay_ms
    }

    /// Record success: the next attempt may be made immediately and the delay starts over.
    pub fn on_success(&mut self) {
        self.failures = 0;
        self.next_attempt_ms = 0;
    }

    #[must_use]
    pub const fn failures(&self) -> u32 {
        self.failures
    }
}
