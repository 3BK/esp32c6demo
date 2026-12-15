//! The supervisor: it feeds the hardware watchdog only while every supervised task has reported
//! within the deadline (REQ-EMB-004). When one has not, the watchdog is left to expire and the chip
//! resets: on a cooperative executor a task that never awaits starves the others without crashing
//! anything, and the reset is the only recovery.
//!
//! UNVERIFIED names: `esp_hal::timer::timg::{MwdtStage, Wdt}` and the calls `set_timeout`, `enable`,
//! `feed`, modelled on the esp-hal watchdog API (`TimerGroup::wdt`). The `Duration` is `esp_hal::time`'s.
use embassy_time::{Duration, Timer};
use esp32c6_embassy_demo::contract::{SUPERVISOR_PERIOD_MS, WATCHDOG_TIMEOUT_MS};
use esp32c6_embassy_demo::watchdog::Verdict;
use esp_hal::peripherals::TIMG0;
use esp_hal::timer::timg::{MwdtStage, Wdt};

use super::shared::Shared;

/// Arm the watchdog. Called once at boot, after every task has been spawned.
pub fn arm(wdt: &mut Wdt<TIMG0<'static>>) {
    wdt.set_timeout(
        MwdtStage::Stage0,
        esp_hal::time::Duration::from_millis(u64::from(WATCHDOG_TIMEOUT_MS)),
    );
    wdt.enable();
    wdt.feed();
}

#[embassy_executor::task]
pub async fn supervisor_task(shared: &'static Shared, mut wdt: Wdt<TIMG0<'static>>) {
    arm(&mut wdt);
    loop {
        match shared.verdict() {
            Verdict::Healthy => wdt.feed(),
            Verdict::Stuck(task) => {
                // Not fed: the watchdog resets the chip in at most WATCHDOG_TIMEOUT_MS.
                log::error!("Task '{}' is stuck: the watchdog is not fed", task.name());
            }
        }
        Timer::after(Duration::from_millis(u64::from(SUPERVISOR_PERIOD_MS))).await;
    }
}
