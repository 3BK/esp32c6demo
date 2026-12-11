//! Pieces shared by every BLE adapter: the context the radio callbacks work on, and the small
//! interface the main loop uses to drive whichever adapter is compiled in.
//!
//! Adapters: `ble_wrapper.rs` (default, built on the `esp32-nimble` crate) and `ble_idf.rs`
//! (opt-in feature `ble-idf`, built directly on the ESP-IDF NimBLE host). See `docs/BLE-LAYER.md`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use esp32c6_freertos_demo::config::Provisioning;
use esp32c6_freertos_demo::gatt::{handle_write, Characteristic, LinkSecurity, WriteOutcome};
use esp32c6_freertos_demo::guard::{GuardEvent, PairingGuard};

use crate::storage::{persist_config, NvsPartition};

pub type SharedProvisioning = Arc<Mutex<Provisioning>>;
pub type SharedGuard = Arc<Mutex<PairingGuard>>;

/// Lock the shared state, recovering the data if a holder panicked.
pub fn lock_prov(state: &Mutex<Provisioning>) -> MutexGuard<'_, Provisioning> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lock the pairing guard, recovering the data if a holder panicked.
pub fn lock_guard(guard: &Mutex<PairingGuard>) -> MutexGuard<'_, PairingGuard> {
    guard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Print the pairing passkey on the serial console only. It is deliberately not routed through the
/// `log` facade, so it cannot be forwarded by a log sink.
pub fn announce_passkey(passkey: u32, scope: &str) {
    println!("BLE pairing passkey: {passkey:06} ({scope})");
}

/// What the radio callbacks work on. Cloned into every callback.
#[derive(Clone)]
pub struct BleContext {
    prov: SharedProvisioning,
    guard: SharedGuard,
    nvs: NvsPartition,
    epoch: Instant,
    rotate_requested: Arc<AtomicBool>,
}

impl BleContext {
    pub fn new(
        prov: SharedProvisioning,
        guard: SharedGuard,
        nvs: NvsPartition,
        epoch: Instant,
    ) -> Self {
        Self {
            prov,
            guard,
            nvs,
            epoch,
            rotate_requested: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Milliseconds since boot.
    pub fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// One write from the radio: apply it to the provisioning state under the shared lock. Returns
    /// the ATT error code to send back when the write is rejected.
    pub fn write(
        &self,
        characteristic: Characteristic,
        link: LinkSecurity,
        data: &[u8],
    ) -> Result<(), u8> {
        let mut prov = lock_prov(&self.prov);
        let outcome = handle_write(&mut prov, link, characteristic, data, |config| {
            persist_config(&self.nvs, config).inspect_err(|err| {
                log::error!("Persisting the configuration failed: {err:?}");
            })
        });
        match outcome {
            WriteOutcome::Staged { changed } => {
                log::info!("BLE staged {} (changed: {changed})", characteristic.name());
                Ok(())
            }
            WriteOutcome::Committed => {
                log::info!("Provisioning committed: the configuration is now locked");
                Ok(())
            }
            WriteOutcome::Rejected(rejection) => {
                log::warn!(
                    "BLE write to {} rejected: {} (ATT error {})",
                    characteristic.name(),
                    rejection.reason.token(),
                    rejection.att.code()
                );
                Err(rejection.att.code())
            }
        }
    }

    /// A BLE client connected: anything staged by an earlier connection is discarded.
    pub fn connected(&self) {
        if lock_prov(&self.prov).clear_staged() {
            log::info!("New BLE connection: discarded values staged earlier");
        }
    }

    /// A BLE client disconnected. `link_was_secure` says whether the link had become encrypted and
    /// authenticated. Staged values are discarded; an insecure end counts as a failed pairing.
    pub fn disconnected(&self, link_was_secure: bool) {
        if lock_prov(&self.prov).clear_staged() {
            log::info!("BLE client left: discarded values that were not committed");
        }
        let now_ms = self.now_ms();
        let mut guard = lock_guard(&self.guard);
        if link_was_secure {
            guard.record_success();
        } else if let GuardEvent::LockoutStarted { duration_ms } = guard.record_failure(now_ms) {
            log::warn!(
                "Repeated failed pairing attempts: advertising suspended for {} s",
                duration_ms / 1000
            );
            self.rotate_requested.store(true, Ordering::Release);
        }
    }

    /// True once after a lock-out started; the caller then rotates the pairing passkey.
    pub fn take_rotate_request(&self) -> bool {
        self.rotate_requested.swap(false, Ordering::AcqRel)
    }

    /// Whether the pairing guard currently allows advertising.
    pub fn advertising_allowed(&self) -> bool {
        lock_guard(&self.guard).advertising_allowed(self.now_ms())
    }
}

/// The interface the main loop uses to drive the compiled-in BLE adapter.
pub trait BleTransport {
    /// Publish the status string (notifies subscribers when it changed).
    fn set_status(&mut self, text: &str);
    /// Start or stop advertising. Must be idempotent: it is called every loop iteration.
    fn advertising(&mut self, on: bool);
    /// Replace the pairing passkey (called after a pairing lock-out started).
    fn rotate_passkey(&mut self);
    /// Terminate any BLE connection (called while the device is not accepting provisioning).
    fn disconnect_all(&mut self) {}
}
