//! Boot: bring up the hardware, open the store and the vault, decide the state, start the tasks
//! (REQ-KEY-002, REQ-VAULT-005, REQ-EMB-001, REQ-EMB-004).
//!
//! The panic handler resets the chip. There is no unwinding on this target (`panic = "abort"`), so no
//! `Drop` runs on a panic and no secret is scrubbed by RAII; the reset is the recovery, and R-43
//! records that RAM is not guaranteed to be cleared by it.
//!
//! Seen in the esp-hal examples (read 2026-12-14): `esp_hal::init(esp_hal::Config::default().
//! with_cpu_clock(CpuClock::max()))`, `esp_alloc::heap_allocator!(..)` in both forms, `TimerGroup::new(
//! peripherals.TIMG0)`, `esp_rtos::start(timg0.timer0)`, `esp_println::logger::init_logger_from_env()`,
//! `esp_hal::system::software_reset()`, `static_cell::StaticCell`. UNVERIFIED: `FlashStorage::new(
//! peripherals.FLASH)`, `Hmac::new(peripherals.HMAC)`, `Rng::new()`, `Rng::random()`,
//! `embassy_net::new(..)`, `BleConnector::new(peripherals.BT, Default::default())`, the TRNG for TLS,
//! the task-spawning API of the embassy-executor release in use.
//! Corrected from the first firmware build: `Hmac::new(HMAC, SHA)`; `WifiController::new` returns the
//! controller and the station interface is `Interface::station()`; `mbedtls_rs::Tls::new` takes a
//! random source. Without a TLS context the telemetry task is not started.
use core::cell::RefCell;

use embassy_executor::Spawner;
use embassy_net::{Config as NetConfig, StackResources};
use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_time::{Duration, Timer};
use esp_hal::clock::CpuClock;
use esp_hal::hmac::Hmac;
use esp_hal::rng::Rng;
use esp_hal::timer::timg::TimerGroup;
use esp_radio::ble::controller::BleConnector;
use esp_radio::wifi::{ControllerConfig, WifiController};
use esp_storage::FlashStorage;
use esp32c6_embassy_demo::config::ProvisioningState;
use esp32c6_embassy_demo::hmac_vault::{FlashHandleSlot, HmacVault};
use esp32c6_embassy_demo::keystore::{
    KeyProtection, KeyStore, key_store_allows, required_key_protection,
};
use esp32c6_embassy_demo::kvstore::{ConfigStore, load_provisioning};
use esp32c6_embassy_demo::vault::KeyVault as _;
use static_cell::StaticCell;
use trouble_host::prelude::ExternalController;

use super::shared::Shared;
use super::storage::{FlashHandle, SharedFlash, find_layout};
use super::vault_hw::{EfuseHmacRoot, HwEntropy};
use super::{ble, control, hmi, supervisor, telemetry, wifi};

/// A panic prints where it happened (never the message: it could hold a formatted value) and resets.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    if let Some(location) = info.location() {
        esp_println::println!("PANIC at {}:{}", location.file(), location.line());
    }
    esp_hal::system::software_reset()
}

/// The key store of the ESP32-C6 as far as the firmware can prove it: `hw-sealed` when the vault
/// answered its probe, otherwise `none` (REQ-KEY-002). Never `hardware-resident` for a P-384 key.
struct EspKeyStore {
    vault_answered: bool,
}

impl KeyStore for EspKeyStore {
    fn protection(&self) -> KeyProtection {
        if self.vault_answered {
            KeyProtection::HwSealed
        } else {
            KeyProtection::None
        }
    }

    fn name(&self) -> &'static str {
        "eFuse HMAC key (KEK derived by the HMAC peripheral)"
    }
}

macro_rules! spawn {
    ($spawner:expr, $task:expr) => {
        match $task {
            Ok(token) => $spawner.spawn(token),
            Err(_) => log::error!("a task could not be created"),
        }
    };
}

pub async fn run(spawner: Spawner) -> ! {
    esp_println::logger::init_logger_from_env();
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));
    // Heap budget (UNMEASURED, HAT-35): the radio, the TLS buffers and the configuration image share it.
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 64 * 1024);
    esp_alloc::heap_allocator!(size: 96 * 1024);
    let timg0 = TimerGroup::new(peripherals.TIMG0);
    esp_rtos::start(timg0.timer0);

    // --- flash, store, vault ---------------------------------------------------------------------------
    static FLASH: StaticCell<SharedFlash> = StaticCell::new();
    let flash: &'static SharedFlash = FLASH.init(BlockingMutex::new(RefCell::new(
        FlashStorage::new(peripherals.FLASH),
    )));
    let layout = match find_layout(flash) {
        Ok(layout) => layout,
        Err(error) => {
            park(&alloc::format!(
                "the partition table is unusable ({error:?}); see partitions.csv"
            ))
            .await
        }
    };
    let handle = FlashHandle::new(flash);
    let store = match ConfigStore::open(handle, layout.config_offset) {
        Ok(store) => store,
        Err(error) => {
            park(&alloc::format!(
                "the configuration store cannot open ({error})"
            ))
            .await
        }
    };
    let slot = match FlashHandleSlot::new(handle, layout.handle_offset) {
        Ok(slot) => slot,
        Err(error) => {
            park(&alloc::format!(
                "the KEK handle sector cannot open ({error})"
            ))
            .await
        }
    };
    let mut rng = Rng::new();
    let seed = u64::from(rng.random()) | (u64::from(rng.random()) << 32);
    // esp-hal 1.3: the HMAC driver needs the SHA peripheral too (the compiler's report). The TLS context
    // no longer needs SHA (mbedtls-rs 0.4 takes a random source instead), so the HMAC driver owns it.
    let mut vault = HmacVault::new(
        EfuseHmacRoot::new(Hmac::new(peripherals.HMAC, peripherals.SHA)),
        slot,
        HwEntropy::new(rng),
    );

    // Is there a vault, and can it still open a sealed key? (REQ-KEY-002, REQ-VAULT-005)
    let (vault_answered, kek_present) = match vault.kek_present() {
        Ok(present) => (true, present),
        Err(error) => {
            log::warn!("Vault: {error}");
            (false, false)
        }
    };
    let key_store = EspKeyStore { vault_answered };
    let protection = key_store.protection();
    log::info!(
        "Key store: {} -> protection '{protection}' (this build requires '{}')",
        key_store.name(),
        required_key_protection()
    );
    if !key_store_allows(protection) {
        log::warn!(
            "Enterprise Wi-Fi is unavailable on this board: the eFuse HMAC key is not usable"
        );
    }
    let mut provisioning = load_provisioning(&store, protection, kek_present);
    if provisioning.state() == ProvisioningState::Unprovisioned {
        // A KEK or handle left by a crash has an unknown history: it is never reused (REQ-VAULT-002).
        if let Err(error) = vault.clear_kek() {
            log::warn!("Vault: could not destroy a stale KEK: {error}");
        }
    } else if !provisioning.verify_vault(&mut vault) {
        log::error!(
            "The sealed enterprise key cannot be opened: the device is faulted; a personality reset is required"
        );
    }

    // --- shared state ----------------------------------------------------------------------------------
    static SHARED: StaticCell<Shared> = StaticCell::new();
    let shared: &'static Shared = SHARED.init(Shared::new(provisioning, vault, store));

    // --- radio, network, TLS ---------------------------------------------------------------------------
    // esp-radio 1.0: `new` returns the controller only; the station interface is a singleton.
    let Ok(controller) = WifiController::new(peripherals.WIFI, ControllerConfig::default()) else {
        park("the Wi-Fi controller could not be created").await
    };
    static RESOURCES: StaticCell<StackResources<4>> = StaticCell::new();
    let (stack, runner) = embassy_net::new(
        esp_radio::wifi::Interface::station(),
        NetConfig::dhcpv4(Default::default()),
        RESOURCES.init(StackResources::new()),
        seed,
    );
    let Ok(connector) = BleConnector::new(peripherals.BT, Default::default()) else {
        park("the BLE controller could not be created").await
    };
    let ble_controller: ExternalController<_, 1> = ExternalController::new(connector);
    // mbedtls-rs 0.4: `Tls::new(&'static mut dyn CryptoRng + Send)` (the compiler's report). The random
    // source is esp-hal's TRNG, which is a true random source only while the radio is on (it is, from
    // here on). UNVERIFIED: that `Trng` implements rand_core 0.10's `CryptoRng` (esp-hal 1.0 documented
    // 0.6 and 0.9; the 1.3 lock lists rand_core 0.6, 0.9 and 0.10 for esp-hal); `TrngSource::new`,
    // `Trng::try_new`. If the TLS context cannot be made, the device still runs: telemetry is off.
    static TRNG_SOURCE: StaticCell<esp_hal::rng::TrngSource<'static>> = StaticCell::new();
    static TRNG: StaticCell<esp_hal::rng::Trng> = StaticCell::new();
    static TLS: StaticCell<mbedtls_rs::Tls<'static>> = StaticCell::new();
    TRNG_SOURCE.init(esp_hal::rng::TrngSource::new(peripherals.RNG, peripherals.ADC1));
    let tls_reference = match esp_hal::rng::Trng::try_new() {
        Ok(trng) => match mbedtls_rs::Tls::new(TRNG.init(trng)) {
            Ok(tls) => Some(TLS.init(tls).reference()),
            Err(_) => {
                log::error!("The TLS context could not be created: telemetry is off");
                None
            }
        },
        Err(_) => {
            log::error!("No true random source for TLS: telemetry is off");
            None
        }
    };

    // --- tasks -----------------------------------------------------------------------------------------
    spawn!(spawner, control::control_task(shared));
    spawn!(spawner, ble::ble_task(shared, ble_controller));
    spawn!(spawner, wifi::net_task(runner));
    spawn!(spawner, wifi::wifi_task(shared, controller, stack));
    match tls_reference {
        Some(tls_reference) => spawn!(
            spawner,
            telemetry::telemetry_task(shared, stack, tls_reference)
        ),
        // Without TLS there is no telemetry, but the supervisor still expects a report from the
        // telemetry task (REQ-EMB-004): an idle task keeps it, or the watchdog would reset the chip.
        None => spawn!(spawner, telemetry::telemetry_idle_task(shared)),
    }
    spawn!(
        spawner,
        hmi::hmi_task(
            shared,
            esp_hal::gpio::Output::new(
                peripherals.GPIO10,
                esp_hal::gpio::Level::Low,
                esp_hal::gpio::OutputConfig::default(),
            ),
            esp_hal::gpio::Input::new(
                peripherals.GPIO9,
                esp_hal::gpio::InputConfig::default().with_pull(esp_hal::gpio::Pull::Up),
            ),
        )
    );
    // The supervisor arms the watchdog; every task has one deadline to report for the first time.
    spawn!(spawner, supervisor::supervisor_task(shared, timg0.wdt));
    log::info!(
        "Boot complete: state {:?}",
        shared.prov.lock().await.state()
    );
    loop {
        Timer::after(Duration::from_secs(3600)).await;
    }
}

/// A board that cannot start safely stays quiet: no radio, no tasks. The reason goes to the console.
async fn park(reason: &str) -> ! {
    log::error!("Cannot start: {reason}");
    loop {
        Timer::after(Duration::from_secs(1)).await;
    }
}
