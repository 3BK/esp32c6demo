//! ESP-IDF wiring: BLE provisioning, Wi-Fi station, NVS persistence, SNTP, HTTPS telemetry
//! and the physical factory reset. Compiled only for `target_os = "espidf"`.
//!
//! Everything that can be decided without hardware (validation, the write-once lifecycle,
//! status strings, payloads, posting policy, the reset timer) lives in the library crate and is
//! unit tested on the host. This module only connects those decisions to ESP-IDF.

use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use embedded_svc::http::client::Client;
use embedded_svc::io::Write;
use embedded_svc::wifi::{AuthMethod, ClientConfiguration, Configuration};
use esp32_nimble::enums::{AuthReq, SecurityIOCap};
use esp32_nimble::utilities::mutex::Mutex as NimbleMutex;
use esp32_nimble::{
    uuid128, BLEAdvertisementData, BLECharacteristic, BLEDevice, BleUuid, NimbleProperties,
};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::delay::FreeRtos;
use esp_idf_svc::hal::gpio::{Level, PinDriver};
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::http::client::{Configuration as HttpConfiguration, EspHttpConnection};
use esp_idf_svc::log::EspLogger;
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, EspNvsPartition, NvsDefault};
use esp_idf_svc::sntp::{EspSntp, SyncStatus};
use esp_idf_svc::wifi::{BlockingWifi, EspWifi};

use esp32c6_freertos_demo::config::{
    is_commit_command, CommitError, ConfigField, DeviceConfig, Provisioning, ProvisioningState,
    UpdateOutcome,
};
use esp32c6_freertos_demo::contract::{
    ADVERTISED_NAME, DEVICE_ID, KEY_PROV_DONE, KEY_TELEMETRY_URL, KEY_WIFI_MODE, KEY_WIFI_PASS,
    KEY_WIFI_SSID, NVS_DONE_BUF_BYTES, NVS_MODE_BUF_BYTES, NVS_NAMESPACE, NVS_PASS_BUF_BYTES,
    NVS_SSID_BUF_BYTES, NVS_URL_BUF_BYTES, PROV_DONE_VALUE, RESET_HOLD_MS,
};
use esp32c6_freertos_demo::reset::HoldTimer;
use esp32c6_freertos_demo::status::{format_device_status, select_security, WifiSecurity};
use esp32c6_freertos_demo::telemetry::{
    build_telemetry_payload, is_success_status, redact_url, should_post_telemetry,
};

const WORKER_STACK_BYTES: usize = 8192;
const TICK_PERIOD_MS: u32 = 2000;
const TICK_QUEUE_DEPTH: usize = 8;
const MAIN_LOOP_PERIOD_MS: u32 = 500;
const SERVICE_EVERY_N_LOOPS: u32 = 10;
const DISCONNECTED_BACKOFF_MS: u32 = 2000;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const PASSKEY_MODULUS: u32 = 1_000_000;
/// After a factory reset, wait up to this many 100 ms steps for the button to be released.
const RESET_RELEASE_WAIT_STEPS: u32 = 300;

type SharedCharacteristic = Arc<NimbleMutex<BLECharacteristic>>;
type WifiDriver = BlockingWifi<EspWifi<'static>>;
type SharedProvisioning = Arc<Mutex<Provisioning>>;

// The UUID literals below are checked against `contracts/` and `src/contract.rs` by
// `scripts/validate_contracts.py` (the `uuid128!` macro needs string literals).
fn service_uuid() -> BleUuid {
    uuid128!("4fafc201-1fb5-459e-8fcc-c5c9c331914b")
}

fn ssid_char_uuid() -> BleUuid {
    uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26a8")
}

fn pass_char_uuid() -> BleUuid {
    uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26a9")
}

fn url_char_uuid() -> BleUuid {
    uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26aa")
}

fn status_char_uuid() -> BleUuid {
    uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26ab")
}

fn mode_char_uuid() -> BleUuid {
    uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26ac")
}

fn commit_char_uuid() -> BleUuid {
    uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26ad")
}

/// Lock the shared state, recovering the data if a holder panicked.
fn lock_prov(state: &Mutex<Provisioning>) -> MutexGuard<'_, Provisioning> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

// --- NVS persistence -----------------------------------------------------------

fn read_nvs_string(nvs: &EspNvs<NvsDefault>, key: &str, buf: &mut [u8]) -> Option<String> {
    match nvs.get_str(key, buf) {
        Ok(value) => value.map(str::to_owned),
        Err(err) => {
            log::warn!("NVS read of '{key}' failed ({err:?}); treating it as unset");
            None
        }
    }
}

fn load_provisioning(nvs_partition: EspNvsPartition<NvsDefault>) -> Result<Provisioning> {
    let nvs = EspNvs::new(nvs_partition, NVS_NAMESPACE, true)?;
    let mut done_buf = [0u8; NVS_DONE_BUF_BYTES];
    let mut ssid_buf = [0u8; NVS_SSID_BUF_BYTES];
    let mut pass_buf = [0u8; NVS_PASS_BUF_BYTES];
    let mut mode_buf = [0u8; NVS_MODE_BUF_BYTES];
    let mut url_buf = [0u8; NVS_URL_BUF_BYTES];

    let done =
        read_nvs_string(&nvs, KEY_PROV_DONE, &mut done_buf).as_deref() == Some(PROV_DONE_VALUE);
    let ssid = read_nvs_string(&nvs, KEY_WIFI_SSID, &mut ssid_buf);
    let password = read_nvs_string(&nvs, KEY_WIFI_PASS, &mut pass_buf);
    let mode = read_nvs_string(&nvs, KEY_WIFI_MODE, &mut mode_buf);
    let url = read_nvs_string(&nvs, KEY_TELEMETRY_URL, &mut url_buf);

    let provisioning = Provisioning::from_stored(
        done,
        ssid.as_deref(),
        password.as_deref(),
        mode.as_deref(),
        url.as_deref(),
    );
    match provisioning.state() {
        ProvisioningState::Unprovisioned => {
            log::info!("No committed configuration: waiting for first-use provisioning over BLE");
        }
        // `Debug` redacts the passphrase and reduces the URL to scheme and host.
        ProvisioningState::Locked => {
            log::info!("Locked configuration loaded: {:?}", provisioning.config());
        }
        ProvisioningState::Faulted => {
            log::error!("Stored configuration is invalid: no writes accepted; factory reset required");
        }
    }
    Ok(provisioning)
}

/// Persist a validated configuration. The commit marker is written last, so an interrupted
/// write leaves the device unprovisioned rather than half configured.
fn save_config(nvs_partition: &EspNvsPartition<NvsDefault>, config: &DeviceConfig) -> Result<()> {
    let nvs = EspNvs::new(nvs_partition.clone(), NVS_NAMESPACE, true)?;
    nvs.set_str(KEY_WIFI_SSID, &config.ssid)?;
    nvs.set_str(KEY_WIFI_PASS, &config.password)?;
    nvs.set_str(KEY_WIFI_MODE, config.mode.as_str())?;
    nvs.set_str(KEY_TELEMETRY_URL, &config.telemetry_url)?;
    nvs.set_str(KEY_PROV_DONE, PROV_DONE_VALUE)?;
    log::info!("Persisted configuration: {config:?}");
    Ok(())
}

// --- BLE provisioning ----------------------------------------------------------

fn publish_ble_status(
    status_char: &SharedCharacteristic,
    status_msg: &str,
    last_status: &mut String,
) {
    if last_status == status_msg {
        return;
    }
    let mut ch = status_char.lock();
    ch.set_value(status_msg.as_bytes());
    ch.notify();
    *last_status = status_msg.to_string();
    log::info!("BLE status updated: {status_msg}");
}

/// Random six-digit pairing passkey, regenerated on every boot.
// The modulo bias is negligible for a one-time, rate-limited pairing code.
#[allow(unsafe_code)]
fn random_passkey() -> u32 {
    // SAFETY: `esp_random` has no preconditions and may be called at any time.
    let raw = unsafe { esp_idf_svc::sys::esp_random() };
    raw % PASSKEY_MODULUS
}

/// REQ-SEC-004: LE Secure Connections pairing with MITM protection and bonding.
/// The device has no display, so the passkey is shown on the serial console
/// (IO capability `DisplayOnly`). All characteristics additionally require an
/// encrypted and authenticated link.
fn configure_ble_security(ble_device: &mut BLEDevice) {
    let passkey = random_passkey();
    ble_device
        .security()
        .set_auth(AuthReq::Bond | AuthReq::Mitm | AuthReq::Sc)
        .set_passkey(passkey)
        .set_io_cap(SecurityIOCap::DisplayOnly)
        .resolve_rpa();
    // Console only: deliberately not routed through the `log` facade.
    println!("BLE pairing passkey: {passkey:06} (valid until the next reboot)");
}

fn secure_write() -> NimbleProperties {
    NimbleProperties::WRITE | NimbleProperties::WRITE_ENC | NimbleProperties::WRITE_AUTHEN
}

fn secure_read_notify() -> NimbleProperties {
    NimbleProperties::READ
        | NimbleProperties::READ_ENC
        | NimbleProperties::READ_AUTHEN
        | NimbleProperties::NOTIFY
}

/// Route writes on `characteristic` into the staging area. A rejected write (invalid value,
/// or the device is already locked) fails the ATT write and changes nothing.
fn bind_config_write(
    characteristic: &SharedCharacteristic,
    state: &SharedProvisioning,
    field: ConfigField,
) {
    let state = Arc::clone(state);
    characteristic.lock().on_write(move |args| {
        let mut provisioning = lock_prov(&state);
        match provisioning.stage(field, args.recv_data()) {
            Ok(UpdateOutcome::Changed) => log::info!("BLE staged {}", field.label()),
            Ok(UpdateOutcome::Unchanged) => {
                log::debug!("BLE write to {} did not change the staged value", field.label());
            }
            Err(err) => {
                log::warn!("BLE write to {} rejected: {err}", field.label());
                args.reject();
            }
        }
    });
}

/// The commit characteristic: validates everything staged, persists it, then locks.
fn bind_commit_write(
    characteristic: &SharedCharacteristic,
    state: &SharedProvisioning,
    nvs_partition: &EspNvsPartition<NvsDefault>,
) {
    let state = Arc::clone(state);
    let nvs_partition = nvs_partition.clone();
    characteristic.lock().on_write(move |args| {
        if !is_commit_command(args.recv_data()) {
            log::warn!("BLE commit write rejected: unrecognised command");
            args.reject();
            return;
        }
        let mut provisioning = lock_prov(&state);
        match provisioning.commit(|config| save_config(&nvs_partition, config)) {
            Ok(()) => log::info!("Provisioning committed: the configuration is now locked"),
            Err(CommitError::Rejected(err)) => {
                log::warn!("BLE commit rejected: {err}");
                args.reject();
            }
            Err(CommitError::Persist(err)) => {
                log::error!("BLE commit failed, configuration could not be persisted: {err:?}");
                args.reject();
            }
        }
    });
}

fn start_ble_provisioning(
    state: &SharedProvisioning,
    nvs_partition: &EspNvsPartition<NvsDefault>,
) -> Result<SharedCharacteristic> {
    let ble_device = BLEDevice::take();
    configure_ble_security(ble_device);

    let server = ble_device.get_server();
    server.on_connect(|_server, desc| {
        log::info!("BLE client connected: {:?}", desc.address());
    });
    server.on_disconnect(|desc, reason| {
        log::info!("BLE client disconnected ({:?}, reason={:?})", desc.address(), reason);
    });

    let service = server.create_service(service_uuid());

    // Config characteristics are write-only: nothing that was written can be read back.
    for (uuid, field) in [
        (ssid_char_uuid(), ConfigField::Ssid),
        (pass_char_uuid(), ConfigField::Password),
        (mode_char_uuid(), ConfigField::Mode),
        (url_char_uuid(), ConfigField::TelemetryUrl),
    ] {
        let characteristic = service.lock().create_characteristic(uuid, secure_write());
        bind_config_write(&characteristic, state, field);
    }

    let commit_char = service
        .lock()
        .create_characteristic(commit_char_uuid(), secure_write());
    bind_commit_write(&commit_char, state, nvs_partition);

    let initial_state = lock_prov(state).state();
    let status_char: SharedCharacteristic = service
        .lock()
        .create_characteristic(status_char_uuid(), secure_read_notify());
    status_char
        .lock()
        .set_value(format_device_status(initial_state, false, "", None).as_bytes());

    let advertising = ble_device.get_advertising();
    advertising.lock().set_data(
        BLEAdvertisementData::new()
            .name(ADVERTISED_NAME)
            .add_service_uuid(service_uuid()),
    )?;
    // REQ-SEC-009: advertise only while the device can still be provisioned.
    if initial_state == ProvisioningState::Unprovisioned {
        advertising.lock().start()?;
        log::info!("BLE provisioning advertising as {ADVERTISED_NAME}");
    } else {
        log::info!("BLE provisioning is closed: not advertising");
    }
    Ok(status_char)
}

fn stop_ble_advertising() {
    match BLEDevice::take().get_advertising().lock().stop() {
        Ok(()) => log::info!("BLE advertising stopped: provisioning is closed"),
        Err(err) => log::warn!("Could not stop BLE advertising: {err:?}"),
    }
}

// --- Factory reset -------------------------------------------------------------

/// REQ-SEC-008: erase all stored data (configuration, BLE bonds) and restart.
///
/// Holding GPIO9 low at reset puts the chip into its ROM download mode, so after erasing we
/// wait for the button to be released before restarting. Returns only if erasing failed.
#[allow(unsafe_code)]
fn factory_reset(button_pressed: impl Fn() -> bool) {
    log::warn!("Factory reset requested: erasing non-volatile storage");
    // SAFETY: both functions take no pointers; nothing in this program uses NVS after this point
    // because the device restarts straight afterwards.
    let (deinit, erase) = unsafe {
        (
            esp_idf_svc::sys::nvs_flash_deinit(),
            esp_idf_svc::sys::nvs_flash_erase(),
        )
    };
    if erase != 0 {
        log::error!("Factory reset failed (nvs_flash_deinit={deinit}, nvs_flash_erase={erase})");
        return;
    }
    println!(
        "Factory reset complete. Release the BOOT button now; the device restarts when it is released."
    );
    for _ in 0..RESET_RELEASE_WAIT_STEPS {
        if !button_pressed() {
            break;
        }
        FreeRtos::delay_ms(100);
    }
    esp_idf_svc::hal::reset::restart();
}

// --- Wi-Fi -----------------------------------------------------------------------

/// Start the station with the committed configuration. `WPA3Personal` / `WPA2Personal` are
/// minimum-security thresholds: an access point offering less is not joined.
fn start_wifi(wifi: &mut WifiDriver, config: &DeviceConfig) -> Result<()> {
    let security = select_security(config.mode, &config.password)
        .ok_or_else(|| anyhow!("no valid Wi-Fi security configuration"))?;
    let auth_method = match security {
        WifiSecurity::Open => AuthMethod::None,
        WifiSecurity::Wpa2Personal => AuthMethod::WPA2Personal,
        WifiSecurity::Wpa3Personal => AuthMethod::WPA3Personal,
    };
    let wifi_config = Configuration::Client(ClientConfiguration {
        ssid: config
            .ssid
            .as_str()
            .try_into()
            .map_err(|_| anyhow!("SSID exceeds maximum length"))?,
        bssid: None,
        auth_method,
        password: config
            .password
            .as_str()
            .try_into()
            .map_err(|_| anyhow!("Passphrase exceeds maximum length"))?,
        channel: None,
        ..Default::default()
    });
    log::info!("Starting Wi-Fi: SSID '{}', security {:?}", config.ssid, security);
    wifi.set_configuration(&wifi_config)?;
    wifi.start()?;
    Ok(())
}

fn ensure_wifi_connected(
    wifi: &mut WifiDriver,
    config: &DeviceConfig,
    status_char: &SharedCharacteristic,
    last_status: &mut String,
) -> Result<()> {
    let ssid = config.ssid.as_str();
    let publish = |connected: bool, ip: Option<&str>, last: &mut String| {
        let status = format_device_status(ProvisioningState::Locked, connected, ssid, ip);
        publish_ble_status(status_char, &status, last);
    };
    if wifi.is_connected()? {
        let ip = wifi.wifi().sta_netif().get_ip_info()?.ip.to_string();
        publish(true, Some(&ip), last_status);
        return Ok(());
    }

    publish(false, None, last_status);
    log::warn!("Wi-Fi disconnected; attempting to connect to '{ssid}'...");
    if let Err(err) = wifi.connect() {
        log::warn!("wifi.connect() failed: {err:?}");
        return Ok(());
    }
    if let Err(err) = wifi.wait_netif_up() {
        log::warn!("wifi.wait_netif_up() failed: {err:?}");
        return Ok(());
    }
    let ip_info = wifi.wifi().sta_netif().get_ip_info()?;
    log::info!("Wi-Fi connected! IP info: {ip_info:?}");
    publish(true, Some(&ip_info.ip.to_string()), last_status);
    Ok(())
}

// --- Telemetry ---------------------------------------------------------------------

/// POST one telemetry sample. HTTPS certificates are validated against the
/// ESP-IDF certificate bundle (see `sdkconfig.defaults`); only 2xx is success.
fn post_telemetry(url: &str, tick: u32) -> Result<()> {
    let url = url.trim();
    if url.is_empty() {
        return Ok(());
    }
    let payload = build_telemetry_payload(DEVICE_ID, tick);
    let payload_bytes = payload.as_bytes();
    let content_len = payload_bytes.len().to_string();

    let http_cfg = HttpConfiguration {
        timeout: Some(HTTP_TIMEOUT),
        use_global_ca_store: false,
        crt_bundle_attach: Some(esp_idf_svc::sys::esp_crt_bundle_attach),
        ..Default::default()
    };
    let conn = EspHttpConnection::new(&http_cfg)?;
    let mut client = Client::wrap(conn);
    let headers = [
        ("Content-Type", "application/json"),
        ("Content-Length", content_len.as_str()),
    ];
    let mut request = client.post(url, &headers)?;
    request.write_all(payload_bytes)?;
    request.flush()?;
    let response = request.submit()?;
    let status = response.status();
    log::info!("HTTP POST to {} (tick #{tick}) -> status {status}", redact_url(url));
    if is_success_status(status) {
        Ok(())
    } else {
        Err(anyhow!("telemetry endpoint answered HTTP {status}"))
    }
}

// --- Entry point -------------------------------------------------------------------

pub fn run() -> Result<()> {
    esp_idf_svc::sys::link_patches();
    EspLogger::initialize_default();

    let peripherals = Peripherals::take()?;
    let sys_loop = EspSystemEventLoop::take()?;
    let nvs_partition = EspDefaultNvsPartition::take()?;

    let provisioning: SharedProvisioning =
        Arc::new(Mutex::new(load_provisioning(nvs_partition.clone())?));
    let status_char = start_ble_provisioning(&provisioning, &nvs_partition)?;
    let mut last_status = format_device_status(lock_prov(&provisioning).state(), false, "", None);
    let mut advertising_stopped =
        lock_prov(&provisioning).state() != ProvisioningState::Unprovisioned;

    // Use GPIO4 rather than strapping pin GPIO8 (wired to the onboard RGB LED on DevKitC-1)
    let mut gpio_out = PinDriver::output(peripherals.pins.gpio4)?;
    gpio_out.set_level(Level::Low)?;

    // BOOT button (GPIO9, external pull-up, pressed = low): hold for 10 s while running to
    // factory-reset. Pressing it *during* a reset would select the ROM download mode instead.
    let reset_button = PinDriver::input(peripherals.pins.gpio9)?;
    let mut reset_timer = HoldTimer::new(RESET_HOLD_MS);

    let (tick_tx, tick_rx) = mpsc::sync_channel::<u32>(TICK_QUEUE_DEPTH);
    // Background FreeRTOS task via std::thread. The bounded queue drops samples
    // instead of growing without limit if the main loop stalls.
    let _worker = thread::Builder::new()
        .name("freertos_worker".into())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || {
            let mut tick: u32 = 0;
            loop {
                tick = tick.wrapping_add(1);
                log::info!("FreeRTOS worker tick #{tick}");
                let _ = tick_tx.try_send(tick);
                FreeRtos::delay_ms(TICK_PERIOD_MS);
            }
        })?;

    // Wall-clock time is required to validate TLS certificate lifetimes.
    let sntp = EspSntp::new_default()?;

    // `None` for the NVS partition: the Wi-Fi driver then keeps its configuration in RAM instead
    // of writing a second plaintext copy of the passphrase to flash.
    let mut wifi = BlockingWifi::wrap(
        EspWifi::new(peripherals.modem, sys_loop.clone(), None)?,
        sys_loop,
    )?;

    let mut wifi_started = false;
    let mut wifi_start_error_logged = false;
    let mut loop_count: u32 = 0;
    let mut latest_tick: Option<u32> = None;
    let mut last_loop = Instant::now();

    loop {
        if let Err(err) = gpio_out.toggle() {
            log::warn!("GPIO toggle failed: {err:?}");
        }
        FreeRtos::delay_ms(MAIN_LOOP_PERIOD_MS);

        let now = Instant::now();
        let elapsed_ms =
            u32::try_from(now.duration_since(last_loop).as_millis()).unwrap_or(u32::MAX);
        last_loop = now;
        if reset_timer.update(reset_button.is_low(), elapsed_ms) {
            factory_reset(|| reset_button.is_low());
        }

        loop_count = loop_count.wrapping_add(1);
        while let Ok(tick) = tick_rx.try_recv() {
            latest_tick = Some(tick);
        }
        if !loop_count.is_multiple_of(SERVICE_EVERY_N_LOOPS) {
            continue;
        }

        let (state, config) = {
            let guard = lock_prov(&provisioning);
            (guard.state(), guard.config().cloned())
        };
        if state != ProvisioningState::Unprovisioned && !advertising_stopped {
            stop_ble_advertising();
            advertising_stopped = true;
        }
        let Some(config) = config else {
            // Unprovisioned or faulted: report it and wait (nothing else is allowed to run).
            publish_ble_status(
                &status_char,
                &format_device_status(state, false, "", None),
                &mut last_status,
            );
            continue;
        };

        // Errors here must never end the main loop (remote-triggered DoS).
        if !wifi_started {
            match start_wifi(&mut wifi, &config) {
                Ok(()) => wifi_started = true,
                Err(err) => {
                    if !wifi_start_error_logged {
                        log::error!("Starting Wi-Fi failed (will retry): {err:?}");
                        wifi_start_error_logged = true;
                    }
                    continue;
                }
            }
        }
        if let Err(err) =
            ensure_wifi_connected(&mut wifi, &config, &status_char, &mut last_status)
        {
            log::warn!("Wi-Fi supervision failed: {err:?}");
        }

        let connected = wifi.is_connected().unwrap_or(false);
        let time_synced = matches!(sntp.get_sync_status(), SyncStatus::Completed);
        if should_post_telemetry(connected, time_synced, &config.telemetry_url) {
            if let Some(tick) = latest_tick.take() {
                if let Err(err) = post_telemetry(&config.telemetry_url, tick) {
                    log::warn!("HTTP telemetry failed for tick #{tick}: {err:?}");
                }
            }
        } else if !connected {
            FreeRtos::delay_ms(DISCONNECTED_BACKOFF_MS);
        }
    }
}
