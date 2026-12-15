//! Factory-reset gesture: a long, physical button hold (REQ-SEC-008).
//!
//! Pure timing logic; reading the button and erasing flash live in `src/fw/hmi.rs`.

use crate::contract::RESET_HOLD_STEP_MAX_MS;

/// Tracks how long a button has been held and reports when the threshold is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldTimer {
    required_ms: u32,
    held_ms: u32,
    fired: bool,
}

impl HoldTimer {
    #[must_use]
    pub const fn new(required_ms: u32) -> Self {
        Self {
            required_ms,
            held_ms: 0,
            fired: false,
        }
    }

    /// Feed one sample. Returns `true` exactly once per continuous hold, when the accumulated
    /// hold time first reaches the threshold. Releasing the button resets everything.
    ///
    /// At most `RESET_HOLD_STEP_MAX_MS` is credited per call, so a main loop that stalls for
    /// many seconds cannot turn a momentary press into a full-length hold.
    pub fn update(&mut self, pressed: bool, elapsed_ms: u32) -> bool {
        if !pressed {
            self.held_ms = 0;
            self.fired = false;
            return false;
        }
        self.held_ms = self
            .held_ms
            .saturating_add(elapsed_ms.min(RESET_HOLD_STEP_MAX_MS));
        if self.held_ms >= self.required_ms && !self.fired {
            self.fired = true;
            true
        } else {
            false
        }
    }

    #[must_use]
    pub const fn held_ms(&self) -> u32 {
        self.held_ms
    }
}
