//! The local HMI: the BOOT button (GPIO9, hold 10 s) and the indicator (GPIO10), and the physical
//! personality reset (REQ-SEC-008, REQ-SEC-013, REQ-SEC-014, REQ-HMI-001, REQ-VAULT-006).
//!
//! It is its own task, sampling every 100 ms, so the gesture works while other tasks are busy
//! connecting or posting. The pins are `esp-hal` driver values: owning the driver is owning the pin,
//! and dropping it releases it (RAII).
//!
//! The reset, in order: ask a commit in progress to stop (`reset_requested`), take the locks, destroy
//! the KEK (which erases the handle), erase the configuration store, wipe the in-memory state, ask
//! the Wi-Fi task to leave the access point, wait for the button to be released (holding GPIO9 low at
//! reset selects the ROM download mode), and restart the chip.
//!
//! Names seen in the esp-hal examples: `esp_hal::gpio::{Level, Output, OutputConfig}` and
//! `Output::new(peripherals.GPIO0, Level::High, OutputConfig::default())`,
//! `esp_hal::system::software_reset()`. UNVERIFIED: `Input`, `InputConfig`, `Pull` and
//! `InputConfig::default().with_pull(Pull::Up)`, `Input::is_high`, `Output::set_level`.
use core::sync::atomic::Ordering;

use embassy_time::{Duration, Instant, Timer, with_timeout};
use esp_hal::gpio::{Input, Level, Output};
use esp32c6_embassy_demo::contract::{HMI_PERIOD_MS, RESET_HOLD_MS};
use esp32c6_embassy_demo::reset::HoldTimer;
use esp32c6_embassy_demo::status::indicator_level;
use esp32c6_embassy_demo::vault::KeyVault as _;
use esp32c6_embassy_demo::watchdog::Task;

use super::shared::Shared;

/// The personality reset. Returns only if it failed (nothing is then changed that cannot be repeated).
async fn personality_reset(shared: &Shared, button: &Input<'_>) {
    log::warn!("Personality reset requested: destroying the KEK and erasing the configuration");
    // A commit in progress sees this between two slices and gives up, so it releases the locks.
    shared.reset_requested.store(true, Ordering::Release);
    {
        let mut prov = shared.prov.lock().await;
        let mut vault = shared.vault.lock().await;
        let mut store = shared.store.lock().await;
        // The KEK first: destroying the key is the safe direction. If the erase then fails the device
        // is left with a sealed record nothing can open, it faults at the next boot, and the reset
        // is simply held again.
        if let Err(error) = vault.clear_kek() {
            log::error!("Personality reset failed: the vault could not destroy the KEK ({error})");
            shared.reset_requested.store(false, Ordering::Release);
            return;
        }
        if let Err(error) = store.erase_all() {
            log::error!(
                "Personality reset failed: erasing the store gave '{error}'; hold the button again"
            );
            shared.reset_requested.store(false, Ordering::Release);
            return;
        }
        prov.wipe();
    }
    // The station leaves the access point before the chip restarts (HAT-28).
    shared.radio_stop.store(true, Ordering::Release);
    let _ = with_timeout(Duration::from_secs(3), shared.radio_stopped.wait()).await;
    esp_println::println!(
        "Personality reset complete. Release the BOOT button now; the device restarts when it is released."
    );
    for _ in 0..300 {
        if button.is_high() {
            break;
        }
        shared.beat(Task::Hmi);
        Timer::after(Duration::from_millis(100)).await;
    }
    esp_hal::system::software_reset()
}

#[embassy_executor::task]
pub async fn hmi_task(
    shared: &'static Shared,
    mut indicator: Output<'static>,
    button: Input<'static>,
) {
    let mut timer = HoldTimer::new(RESET_HOLD_MS);
    let mut last = Instant::now();
    loop {
        Timer::after(Duration::from_millis(u64::from(HMI_PERIOD_MS))).await;
        shared.beat(Task::Hmi);
        let now = Instant::now();
        let elapsed_ms = u32::try_from((now - last).as_millis()).unwrap_or(u32::MAX);
        last = now;
        let state = shared.prov.lock().await.state();
        let level = if indicator_level(state, now.as_millis()) {
            Level::High
        } else {
            Level::Low
        };
        indicator.set_level(level);
        // Pressed = low.
        if timer.update(!button.is_high(), elapsed_ms) {
            personality_reset(shared, &button).await;
        }
    }
}
