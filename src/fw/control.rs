//! The control task: every 500 ms it decides whether BLE may advertise, publishes the status string,
//! and does the clean-up that a connection that ended could not do itself (REQ-PROV-010,
//! REQ-VAULT-002, REQ-SEC-009, REQ-SEC-010, REQ-RAII-005).
//!
//! Nothing here blocks: the locks are held for a moment, and the task reports to the supervisor on
//! every pass.
use embassy_time::{Duration, Timer};
use esp32c6_embassy_demo::config::ProvisioningState;
use esp32c6_embassy_demo::guard::GuardEvent;
use esp32c6_embassy_demo::status::format_status;
use esp32c6_embassy_demo::watchdog::Task;

use super::shared::Shared;

/// Apply what the connections that ended left to do: discard staged values, destroy an unused KEK,
/// and tell the pairing guard how each connection ended. Also called by the BLE task when a new
/// connection starts, so a client never sees what the last one left behind.
pub async fn settle_connections(shared: &Shared) {
    let (secure, insecure) = shared.take_ended();
    if secure == 0 && insecure == 0 {
        return;
    }
    {
        let mut prov = shared.prov.lock().await;
        let mut vault = shared.vault.lock().await;
        if prov.clear_staged() {
            log::info!("A BLE client left: discarded values that were not committed");
        }
        if prov.discard_kek(&mut *vault) {
            log::info!("A BLE client left: destroyed the key-encryption key that was not used");
        }
    }
    let now = Shared::uptime_ms();
    let mut guard = shared.guard.lock().await;
    if secure > 0 {
        guard.record_success();
    }
    for _ in 0..insecure {
        if let GuardEvent::LockoutStarted { duration_ms } = guard.record_failure(now) {
            log::warn!(
                "Repeated failed pairing attempts: advertising suspended for {} s",
                duration_ms / 1000
            );
        }
    }
}

#[embassy_executor::task]
pub async fn control_task(shared: &'static Shared) {
    loop {
        shared.beat(Task::Control);
        settle_connections(shared).await;
        let (state, status) = {
            let prov = shared.prov.lock().await;
            let link = shared.link.lock(core::cell::Cell::get);
            let ip = shared.ip_text();
            (
                prov.state(),
                format_status(&prov, link.connected, ip.as_deref()),
            )
        };
        let may_advertise = state == ProvisioningState::Unprovisioned
            && shared
                .guard
                .lock()
                .await
                .advertising_allowed(Shared::uptime_ms());
        shared
            .advertise
            .store(may_advertise, core::sync::atomic::Ordering::Release);
        shared.disconnect_requested.store(
            state != ProvisioningState::Unprovisioned,
            core::sync::atomic::Ordering::Release,
        );
        if shared.set_status(&status) {
            log::info!("Status: {status}");
        }
        Timer::after(Duration::from_millis(500)).await;
    }
}
