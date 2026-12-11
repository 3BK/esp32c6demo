//! ESP-IDF wiring: BLE provisioning, Wi-Fi station, NVS persistence, SNTP and
//! HTTPS telemetry. Compiled only for `target_os = "espidf"`.
//!
//! Everything that can be decided without hardware (validation, status
//! strings, payloads, posting policy) lives in the library crate and is unit
//! tested on the host. This module only connects those decisions to ESP-IDF.

use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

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

use esp32c6_freertos_demo::config::{ConfigField, RuntimeConfig, UpdateOutcome};
use esp32c6_freertos_demo::contract::{
    ADVERTISED_NAME, DEVICE_ID, KEY_TELEMETRY_URL, KEY_WIFI_PASS, KEY_WIFI_SSID, NVS_NAMESPACE,
    NVS_PASS_BUF_BYTES, NVS_SSID_BUF_BYTES, NVS_URL_BUF_BYTES,
};
use esp32c6_freertos_demo::status::{format_wifi_status, select_security, WifiSecurity};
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

type SharedCharacteristic = Arc<NimbleMutex<BLECharacteristic>>;
type WifiDriver = BlockingWifi<EspWifi<'static>>;

// The UUID literals below are checked against `contracts/` and
// `src/contract.rs` by `scripts/validate_contracts.py` (the `uuid128!` macro
// needs string literals).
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

/// Lock the shared configuration, recovering the data if a holder panicked.
fn lock_config(state: &Mutex<RuntimeConfig>) -> MutexGuard<'_, RuntimeConfig> {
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

fn load_config(nvs_partition: EspNvsPartition<NvsDefault>) -> Result<RuntimeConfig> {
    let nvs = EspNvs::new(nvs_partition, NVS_NAMESPACE, true)?;
    let mut ssid_buf = [0u8; NVS_SSID_BUF_BYTES];
    let mut pass_buf = [0u8; NVS_PASS_BUF_BYTES];
    let mut url_buf = [0u8; NVS_URL_BUF_BYTES];

    let (config, rejected) = RuntimeConfig::from_stored(
        read_nvs_string(&nvs, KEY_WIFI_SSID, &mut ssid_buf),
        read_nvs_string(&nvs, KEY_WIFI_PASS, &mut pass_buf),
        read_nvs_string(&nvs, KEY_TELEMETRY_URL, &mut url_buf),
    );
    for field in rejected {
        log::warn!("Stored {} failed validation and was ignored", field.label());
    }
    // `Debug` redacts the passphrase and reduces the URL to scheme and host.
    log::info!("Loaded configuration: {config:?}");
    Ok(config)
}

fn save_config(nvs_partition: &EspNvsPartition<NvsDefault>, config: &RuntimeConfig) -> Result<()> {
    let nvs = EspNvs::new(nvs_partition.clone(), NVS_NAMESPACE, true)?;
    nvs.set_str(KEY_WIFI_SSID, &config.ssid)?;
    nvs.set_str(KEY_WIFI_PASS, &config.password)?;
    nvs.set_str(KEY_TELEMETRY_URL, &config.telemetry_url)?;
    log::info!("Persisted configuration: {config:?}");
    Ok(())
}

/// Write pending changes to NVS and return a snapshot for this cycle.
fn persist_and_snapshot(
    config_state: &Mutex<RuntimeConfig>,
    nvs_partition: &EspNvsPartition<NvsDefault>,
) -> RuntimeConfig {
    let mut guard = lock_config(config_state);
    if guard.dirty {
        match save_config(nvs_partition, &guard) {
            Ok(()) => guard.dirty = false,
            Err(err) => log::warn!("Failed to persist configuration to NVS: {err:?}"),
        }
    }
    guard.clone()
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

fn secure_read_write() -> NimbleProperties {
    NimbleProperties::READ
        | NimbleProperties::READ_ENC
        | NimbleProperties::READ_AUTHEN
        | secure_write()
}

fn secure_read_notify() -> NimbleProperties {
    NimbleProperties::READ
        | NimbleProperties::READ_ENC
        | NimbleProperties::READ_AUTHEN
        | NimbleProperties::NOTIFY
}

/// Route writes on `characteristic` through validated configuration updates.
fn bind_config_write(
    characteristic: &SharedCharacteristic,
    config_state: &Arc<Mutex<RuntimeConfig>>,
    field: ConfigField,
) {
    let state = Arc::clone(config_state);
    characteristic.lock().on_write(move |args| {
        let mut config = lock_config(&state);
        match config.apply_update(field, args.recv_data()) {
            Ok(UpdateOutcome::Changed) => {
                log::info!("BLE updated {} (rev {})", field.label(), config.revision);
            }
            Ok(UpdateOutcome::Unchanged) => {
                log::debug!("BLE write to {} did not change the value", field.label());
            }
            Err(err) => {
                log::warn!("BLE write to {} rejected: {err}", field.label());
                args.reject();
            }
        }
    });
}

fn start_ble_provisioning(
    config_state: &Arc<Mutex<RuntimeConfig>>,
) -> Result<SharedCharacteristic> {
    let ble_device = BLEDevice::take();
    configure_ble_security(ble_device);

    let server = ble_device.get_server();
    server.on_connect(|_server, desc| {
        log::info!("BLE client connected: {:?}", desc.address());
    });
    server.on_disconnect(|desc, reason| {
        log::info!(
            "BLE client disconnected ({:?}, reason={:?}); advertising continues",
            desc.address(),
            reason
        );
    });

    let service = server.create_service(service_uuid());

    let ssid_char = service
        .lock()
        .create_characteristic(ssid_char_uuid(), secure_write());
    bind_config_write(&ssid_char, config_state, ConfigField::Ssid);

    let pass_char = service
        .lock()
        .create_characteristic(pass_char_uuid(), secure_write());
    bind_config_write(&pass_char, config_state, ConfigField::Password);

    let initial_url = lock_config(config_state).telemetry_url.clone();
    let url_char = service
        .lock()
        .create_characteristic(url_char_uuid(), secure_read_write());
    url_char.lock().set_value(initial_url.as_bytes());
    bind_config_write(&url_char, config_state, ConfigField::TelemetryUrl);

    let status_char: SharedCharacteristic = service
        .lock()
        .create_characteristic(status_char_uuid(), secure_read_notify());
    status_char.lock().set_value(b"disconnected");

    let advertising = ble_device.get_advertising();
    advertising.lock().set_data(
        BLEAdvertisementData::new()
            .name(ADVERTISED_NAME)
            .add_service_uuid(service_uuid()),
    )?;
    advertising.lock().start()?;
    log::info!("BLE provisioning advertising as {ADVERTISED_NAME}");
    Ok(status_char)
}

// --- Wi-Fi -----------------------------------------------------------------------

fn stop_wifi(wifi: &mut WifiDriver) {
    if wifi.is_started().unwrap_or(false) {
        let _ = wifi.disconnect();
        let _ = wifi.stop();
    }
}

fn apply_wifi_config_if_needed(
    wifi: &mut WifiDriver,
    desired: &RuntimeConfig,
    applied_rev: &mut u64,
    status_char: &SharedCharacteristic,
    last_status: &mut String,
) -> Result<()> {
    if *applied_rev == desired.revision {
        return Ok(());
    }
    // Mark the revision as handled up-front so a bad configuration is
    // reported once instead of on every service cycle.
    *applied_rev = desired.revision;

    let security = if desired.ssid.is_empty() {
        None
    } else {
        select_security(&desired.password)
    };
    let Some(security) = security else {
        log::info!("Wi-Fi not configured (an SSID and a valid passphrase are required)");
        stop_wifi(wifi);
        publish_ble_status(status_char, &format_wifi_status(false, "", None), last_status);
        return Ok(());
    };

    let auth_method = match security {
        WifiSecurity::Open => AuthMethod::None,
        WifiSecurity::Wpa2OrBetter => AuthMethod::WPA2Personal,
    };
    let wifi_config = Configuration::Client(ClientConfiguration {
        ssid: desired
            .ssid
            .as_str()
            .try_into()
            .map_err(|_| anyhow!("SSID exceeds maximum length"))?,
        bssid: None,
        auth_method,
        password: desired
            .password
            .as_str()
            .try_into()
            .map_err(|_| anyhow!("Passphrase exceeds maximum length"))?,
        channel: None,
        ..Default::default()
    });

    log::info!(
        "Applying Wi-Fi configuration for SSID '{}' (rev {})",
        desired.ssid,
        desired.revision
    );
    stop_wifi(wifi);
    wifi.set_configuration(&wifi_config)?;
    wifi.start()?;
    publish_ble_status(
        status_char,
        &format_wifi_status(false, &desired.ssid, None),
        last_status,
    );
    Ok(())
}

fn ensure_wifi_connected(
    wifi: &mut WifiDriver,
    desired: &RuntimeConfig,
    status_char: &SharedCharacteristic,
    last_status: &mut String,
) -> Result<()> {
    let ssid = desired.ssid.as_str();
    let configured = !ssid.is_empty() && select_security(&desired.password).is_some();
    if !configured || !wifi.is_started()? {
        publish_ble_status(status_char, &format_wifi_status(false, "", None), last_status);
        return Ok(());
    }
    if wifi.is_connected()? {
        let ip = wifi.wifi().sta_netif().get_ip_info()?.ip.to_string();
        publish_ble_status(
            status_char,
            &format_wifi_status(true, ssid, Some(&ip)),
            last_status,
        );
        return Ok(());
    }

    publish_ble_status(
        status_char,
        &format_wifi_status(false, ssid, None),
        last_status,
    );
    log::warn!("Wi-Fi disconnected; attempting to connect to '{ssid}'...");
    if let Err(err) = wifi.connect() {
        log::warn!("wifi.connect() failed: {err:?}");
        publish_ble_status(status_char, &format_wifi_status(false, "", None), last_status);
        return Ok(());
    }
    if let Err(err) = wifi.wait_netif_up() {
        log::warn!("wifi.wait_netif_up() failed: {err:?}");
        publish_ble_status(status_char, &format_wifi_status(false, "", None), last_status);
        return Ok(());
    }
    let ip_info = wifi.wifi().sta_netif().get_ip_info()?;
    log::info!("Wi-Fi connected! IP info: {ip_info:?}");
    publish_ble_status(
        status_char,
        &format_wifi_status(true, ssid, Some(&ip_info.ip.to_string())),
        last_status,
    );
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
    log::info!(
        "HTTP POST to {} (tick #{tick}) -> status {status}",
        redact_url(url)
    );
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

    let config_state = Arc::new(Mutex::new(load_config(nvs_partition.clone())?));
    let status_char = start_ble_provisioning(&config_state)?;
    let mut last_status = String::from("disconnected");

    // Use GPIO4 rather than strapping pin GPIO8 (wired to the onboard RGB LED on DevKitC-1)
    let mut gpio_out = PinDriver::output(peripherals.pins.gpio4)?;
    gpio_out.set_level(Level::Low)?;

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

    let mut wifi = BlockingWifi::wrap(
        EspWifi::new(
            peripherals.modem,
            sys_loop.clone(),
            Some(nvs_partition.clone()),
        )?,
        sys_loop,
    )?;

    let mut applied_rev: u64 = 0;
    let mut loop_count: u32 = 0;
    let mut latest_tick: Option<u32> = None;

    loop {
        if let Err(err) = gpio_out.toggle() {
            log::warn!("GPIO toggle failed: {err:?}");
        }
        FreeRtos::delay_ms(MAIN_LOOP_PERIOD_MS);
        loop_count = loop_count.wrapping_add(1);
        while let Ok(tick) = tick_rx.try_recv() {
            latest_tick = Some(tick);
        }
        if loop_count % SERVICE_EVERY_N_LOOPS != 0 {
            continue;
        }

        let snapshot = persist_and_snapshot(&config_state, &nvs_partition);
        // Errors here must never end the main loop (remote-triggered DoS).
        if let Err(err) = apply_wifi_config_if_needed(
            &mut wifi,
            &snapshot,
            &mut applied_rev,
            &status_char,
            &mut last_status,
        ) {
            log::error!("Applying Wi-Fi configuration failed: {err:?}");
        }
        if let Err(err) =
            ensure_wifi_connected(&mut wifi, &snapshot, &status_char, &mut last_status)
        {
            log::warn!("Wi-Fi supervision failed: {err:?}");
        }

        let connected = wifi.is_connected().unwrap_or(false);
        let time_synced = matches!(sntp.get_sync_status(), SyncStatus::Completed);
        if should_post_telemetry(connected, time_synced, &snapshot.telemetry_url) {
            if let Some(tick) = latest_tick.take() {
                if let Err(err) = post_telemetry(&snapshot.telemetry_url, tick) {
                    log::warn!("HTTP telemetry failed for tick #{tick}: {err:?}");
                }
            }
        } else if !connected {
            FreeRtos::delay_ms(DISCONNECTED_BACKOFF_MS);
        }
    }
}
