//! State shared by the tasks, and the RAII values that keep it consistent (REQ-EMB-006,
//! REQ-RAII-005).
//!
//! Locking rules, the same everywhere: the provisioning state first, then the vault, then the store;
//! a lock is never held across a network await; the async mutexes are Embassy's (`CriticalSection`
//! raw mutex, so the type is `Sync` and an interrupt can never see a half-updated lock).
//!
//! Rust has no async `Drop`. A connection therefore cannot clean up when it ends from inside its
//! destructor; its [`ConnectionScope`] raises flags in `Drop` (which always runs, also when the task's
//! future is cancelled), and the control task, which can await, does the clean-up
//! ([`crate::fw::control`]). A new connection also cleans up before it accepts a write.
//!
//! Names seen in the esp-hal examples: `embassy_sync` is a dependency of every Embassy example.
//! Everything else in this file is plain Rust over `embassy-sync` and `embassy-time`.
use alloc::format;
use alloc::string::String;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex as Raw;
use embassy_sync::mutex::Mutex;
use embassy_sync::signal::Signal;
use embassy_time::Instant;
use esp32c6_embassy_demo::clock::Clock;
use esp32c6_embassy_demo::config::Provisioning;
use esp32c6_embassy_demo::guard::PairingGuard;
use esp32c6_embassy_demo::hmac_vault::{FlashHandleSlot, HmacVault};
use esp32c6_embassy_demo::kvstore::ConfigStore;
use esp32c6_embassy_demo::watchdog::{Liveness, Task, Verdict};

use super::storage::FlashHandle;
use super::vault_hw::{EfuseHmacRoot, HwEntropy};

/// The vault of this firmware: eFuse-rooted KEK, handle in its own flash sector, hardware RNG.
pub type FwVault = HmacVault<EfuseHmacRoot, FlashHandleSlot<FlashHandle>, HwEntropy>;

/// What the Wi-Fi task knows about the link, for the status string and the telemetry task.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinkState {
    pub connected: bool,
    pub ipv4: Option<[u8; 4]>,
}

pub struct Shared {
    pub prov: Mutex<Raw, Provisioning>,
    pub vault: Mutex<Raw, FwVault>,
    pub guard: Mutex<Raw, PairingGuard>,
    pub store: Mutex<Raw, ConfigStore<FlashHandle>>,
    pub clock: BlockingMutex<Raw, Cell<Clock>>,
    pub link: BlockingMutex<Raw, Cell<LinkState>>,
    liveness: BlockingMutex<Raw, RefCell<Liveness>>,
    status: BlockingMutex<Raw, RefCell<String>>,
    /// The control task decides; the BLE task obeys.
    pub advertise: AtomicBool,
    pub disconnect_requested: AtomicBool,
    /// Set by the reset task while it waits for the locks; a commit in progress abandons its work.
    pub reset_requested: AtomicBool,
    /// Set by the reset task; the Wi-Fi task disconnects, stops, and signals `radio_stopped`.
    pub radio_stop: AtomicBool,
    pub radio_stopped: Signal<Raw, ()>,
    /// Connections that ended since the control task last looked, by how they ended.
    ended_secure: AtomicU32,
    ended_insecure: AtomicU32,
    connection_ended: Signal<Raw, ()>,
}

impl Shared {
    pub fn new(prov: Provisioning, vault: FwVault, store: ConfigStore<FlashHandle>) -> Self {
        Self {
            prov: Mutex::new(prov),
            vault: Mutex::new(vault),
            guard: Mutex::new(PairingGuard::new()),
            store: Mutex::new(store),
            clock: BlockingMutex::new(Cell::new(Clock::new())),
            link: BlockingMutex::new(Cell::new(LinkState::default())),
            liveness: BlockingMutex::new(RefCell::new(Liveness::new(0))),
            status: BlockingMutex::new(RefCell::new(String::new())),
            advertise: AtomicBool::new(false),
            disconnect_requested: AtomicBool::new(false),
            reset_requested: AtomicBool::new(false),
            radio_stop: AtomicBool::new(false),
            radio_stopped: Signal::new(),
            ended_secure: AtomicU32::new(0),
            ended_insecure: AtomicU32::new(0),
            connection_ended: Signal::new(),
        }
    }

    /// Milliseconds since boot (the Embassy monotonic timer).
    #[must_use]
    pub fn uptime_ms() -> u64 {
        Instant::now().as_millis()
    }

    /// `task` is alive.
    pub fn beat(&self, task: Task) {
        let now = Self::uptime_ms();
        self.liveness
            .lock(|liveness| liveness.borrow_mut().beat(task, now));
    }

    /// The supervisor's verdict now.
    #[must_use]
    pub fn verdict(&self) -> Verdict {
        let now = Self::uptime_ms();
        self.liveness.lock(|liveness| liveness.borrow().check(now))
    }

    /// Publish the status string; true when it changed.
    pub fn set_status(&self, text: &str) -> bool {
        self.status.lock(|status| {
            let mut status = status.borrow_mut();
            if *status == text {
                false
            } else {
                status.clear();
                status.push_str(text);
                true
            }
        })
    }

    #[must_use]
    pub fn status(&self) -> String {
        self.status.lock(|status| status.borrow().clone())
    }

    /// `a.b.c.d` for the status string.
    #[must_use]
    pub fn ip_text(&self) -> Option<String> {
        let link = self.link.lock(|link| link.get());
        link.ipv4
            .map(|ip| format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]))
    }

    /// Called from `Drop` of a [`ConnectionScope`]: no await, no lock.
    fn connection_ended(&self, secure: bool) {
        let counter = if secure {
            &self.ended_secure
        } else {
            &self.ended_insecure
        };
        counter.fetch_add(1, Ordering::AcqRel);
        self.connection_ended.signal(());
    }

    /// Take the counts of connections that ended since the last call: `(secure, insecure)`.
    pub fn take_ended(&self) -> (u32, u32) {
        (
            self.ended_secure.swap(0, Ordering::AcqRel),
            self.ended_insecure.swap(0, Ordering::AcqRel),
        )
    }

    /// Wait until a connection has ended (or the caller's timeout elapses first).
    pub async fn wait_connection_ended(&self) {
        self.connection_ended.wait().await;
    }
}

/// One BLE connection. Dropping it - when the client leaves, when the connection is replaced, when the
/// task's future is cancelled - raises the flag that makes the control task discard what the
/// connection staged and destroy an unused KEK (REQ-PROV-010, REQ-VAULT-002, REQ-RAII-005).
pub struct ConnectionScope<'a> {
    shared: &'a Shared,
    secure: bool,
}

impl<'a> ConnectionScope<'a> {
    #[must_use]
    pub const fn new(shared: &'a Shared) -> Self {
        Self {
            shared,
            secure: false,
        }
    }

    /// Record whether the link was encrypted and authenticated when the connection ended.
    pub const fn mark_secure(&mut self, secure: bool) {
        self.secure = secure;
    }
}

impl Drop for ConnectionScope<'_> {
    fn drop(&mut self) {
        self.shared.connection_ended(self.secure);
    }
}
