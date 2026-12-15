//! Task liveness for a cooperative executor (REQ-EMB-004). Pure logic: time is passed in.
//!
//! On a single Embassy executor one task that never awaits (a blocking driver call, a CPU-bound loop,
//! an endless retry) silently stops every other task: the BLE host, the reset button, the telemetry.
//! Nothing crashes, so nothing restarts. The defence is a supervisor task that feeds the hardware
//! watchdog **only while every supervised task has reported recently**; when one has not, the watchdog
//! is left to expire and the chip resets, which is the safe state of this device (the configuration is
//! in flash, the secrets are in RAM only while in use).
//!
//! The supervisor itself is a task on the same executor, so it cannot tell a stuck executor from a
//! stuck task; it does not need to: if the executor is stuck the supervisor does not run, the watchdog
//! is not fed, and the chip resets all the same.
use crate::contract::LIVENESS_DEADLINE_MS;

/// The supervised tasks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Task {
    /// The control loop: advertising decision, status, discarding what a connection left behind.
    Control,
    /// The BLE host and the GATT server.
    Ble,
    /// The Wi-Fi supervisor.
    Wifi,
    /// SNTP and the telemetry POST.
    Telemetry,
    /// The reset button and the indicator.
    Hmi,
}

impl Task {
    /// Every supervised task.
    pub const ALL: [Self; 5] = [
        Self::Control,
        Self::Ble,
        Self::Wifi,
        Self::Telemetry,
        Self::Hmi,
    ];

    /// Short name for logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Control => "control",
            Self::Ble => "ble",
            Self::Wifi => "wifi",
            Self::Telemetry => "telemetry",
            Self::Hmi => "hmi",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Control => 0,
            Self::Ble => 1,
            Self::Wifi => 2,
            Self::Telemetry => 3,
            Self::Hmi => 4,
        }
    }
}

/// What the supervisor concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every task has reported within the deadline: feed the watchdog.
    Healthy,
    /// This task has not reported within the deadline: do not feed the watchdog.
    Stuck(Task),
}

impl Verdict {
    /// True when the hardware watchdog may be fed.
    #[must_use]
    pub const fn may_feed(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

/// Last report time of every task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Liveness {
    deadline_ms: u64,
    last_ms: [u64; 5],
}

impl Liveness {
    /// Start supervising at `now_ms`: every task gets one full deadline to report for the first time.
    #[must_use]
    pub const fn new(now_ms: u64) -> Self {
        Self::with_deadline(now_ms, LIVENESS_DEADLINE_MS)
    }

    /// [`Liveness::new`] with another deadline.
    #[must_use]
    pub const fn with_deadline(now_ms: u64, deadline_ms: u64) -> Self {
        Self {
            deadline_ms,
            last_ms: [now_ms; 5],
        }
    }

    /// `task` is alive at `now_ms`.
    pub const fn beat(&mut self, task: Task, now_ms: u64) {
        self.last_ms[task.index()] = now_ms;
    }

    /// The verdict at `now_ms`: the first task, in [`Task::ALL`] order, that has been silent for more
    /// than the deadline.
    #[must_use]
    pub fn check(&self, now_ms: u64) -> Verdict {
        for task in Task::ALL {
            let silent = now_ms.saturating_sub(self.last_ms[task.index()]);
            if silent > self.deadline_ms {
                return Verdict::Stuck(task);
            }
        }
        Verdict::Healthy
    }
}
