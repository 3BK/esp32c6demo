//! ESP-IDF orchestration: main loop, Wi-Fi station, SNTP, HTTPS telemetry, local HMI task and the
//! physical factory reset. Compiled only for `target_os = "espidf"`.
//!
//! Everything that can be decided without hardware (validation, the write-once lifecycle, status
//! strings, payloads, posting policy, timers, the GATT rules) lives in the library crate and is unit
//! tested on the host. BLE is reached only through the [`BleTransport`] interface, so the adapter
//! (`ble_wrapper.rs` or `ble_idf.rs`) can be replaced without touching this file.

use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow};
use embedded_svc::http::client::Client;
use embedded_svc::io::Write;
use embedded_svc::wifi::{AuthMethod, ClientConfiguration, Configuration, PmfConfiguration};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::delay::FreeRtos;
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::http::client::{Configuration as HttpConfiguration, EspHttpConnection};
use esp_idf_svc::log::EspLogger;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use esp_idf_svc::sntp::{EspSntp, SyncStatus};
use esp_idf_svc::wifi::{BlockingWifi, EspWifi};

use esp32c6_freertos_demo::config::{DeviceConfig, ProvisioningState};
use esp32c6_freertos_demo::contract::{
    DEVICE_ID, HMI_PERIOD_MS, INDICATOR_GPIO, RESET_BUTTON_GPIO, RESET_HOLD_MS,
};
use esp32c6_freertos_demo::guard::{Backoff, PairingGuard};
use esp32c6_freertos_demo::reset::HoldTimer;
use esp32c6_freertos_demo::status::{
    WifiSecurity, format_status, indicator_level, select_security,
};
use esp32c6_freertos_demo::telemetry::{
    build_telemetry_payload, is_success_status, redact_url, should_post_telemetry,
};

#[cfg(feature = "ble-idf")]
use crate::ble_idf::IdfBle as Ble;
#[cfg(not(feature = "ble-idf"))]
use crate::ble_wrapper::WrapperBle as Ble;

use crate::ble_common::{BleContext, BleTransport, SharedGuard, SharedProvisioning, lock_prov};
use crate::platform;
use crate::storage::{NvsPartition, load_provisioning};

const WORKER_STACK_BYTES: usize = 8192;
const HMI_STACK_BYTES: usize = 4096;
const TICK_PERIOD_MS: u32 = 2000;
const TICK_QUEUE_DEPTH: usize = 8;
const MAIN_LOOP_PERIOD_MS: u32 = 500;
const SERVICE_EVERY_N_LOOPS: u32 = 10;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
/// After a factory reset, wait up to this many 100 ms steps for the button to be released.
const RESET_RELEASE_WAIT_STEPS: u32 = 300;

type WifiDriver = BlockingWifi<EspWifi<'static>>;

// --- Factory reset and local HMI --------------------------------------------------------------------

/// REQ-SEC-008, REQ-SEC-013: erase all stored data and restart.
///
/// Runs under the same lock that serialises a BLE commit, so a reset can never interleave with a
/// commit. Storage is erased first; only if that succeeds is the in-memory state wiped. Holding
/// GPIO9 low at reset selects the ROM download mode, so the restart waits for the button release.
fn factory_reset(state: &SharedProvisioning) {
    log::warn!("Factory reset requested: erasing non-volatile storage");
    {
        let mut provisioning = lock_prov(state);
        if let Err(code) = platform::erase_nvs() {
            log::error!(
                "Factory reset failed: nvs_flash_erase returned {code}; nothing was changed"
            );
            return;
        }
        provisioning.wipe();
    }
    println!(
        "Factory reset complete. Release the BOOT button now; the device restarts when it is released."
    );
    for _ in 0..RESET_RELEASE_WAIT_STEPS {
        if platform::gpio_read(RESET_BUTTON_GPIO) {
            break;
        }
        FreeRtos::delay_ms(100);
    }
    platform::restart();
}

/// REQ-SEC-014, REQ-HMI-001: a dedicated task samples the BOOT button and drives the indicator.
/// It does not depend on the main loop, which can be blocked for many seconds by a Wi-Fi connect or
/// a telemetry POST, so the reset gesture stays responsive.
fn spawn_hmi(state: SharedProvisioning, epoch: Instant) -> Result<()> {
    thread::Builder::new()
        .name("hmi".into())
        .stack_size(HMI_STACK_BYTES)
        .spawn(move || {
            if let Err(code) = platform::gpio_output(INDICATOR_GPIO) {
                log::warn!("Indicator GPIO{INDICATOR_GPIO} unavailable (esp_err {code})");
            }
            if let Err(code) = platform::gpio_input_pullup(RESET_BUTTON_GPIO) {
                log::warn!("Reset button GPIO{RESET_BUTTON_GPIO} unavailable (esp_err {code})");
            }
            let mut timer = HoldTimer::new(RESET_HOLD_MS);
            let mut last = Instant::now();
            loop {
                FreeRtos::delay_ms(HMI_PERIOD_MS);
                let now = Instant::now();
                let elapsed_ms =
                    u32::try_from(now.duration_since(last).as_millis()).unwrap_or(u32::MAX);
                last = now;
                let uptime_ms = u64::try_from(now.duration_since(epoch).as_millis()).unwrap_or(0);

                let provisioning_state = lock_prov(&state).state();
                platform::gpio_write(
                    INDICATOR_GPIO,
                    indicator_level(provisioning_state, uptime_ms),
                );

                // Pressed = low.
                let pressed = !platform::gpio_read(RESET_BUTTON_GPIO);
                if timer.update(pressed, elapsed_ms) {
                    factory_reset(&state);
                }
            }
        })?;
    Ok(())
}

// --- Wi-Fi ---------------------------------------------------------------------------------------------

fn stop_wifi(wifi: &mut WifiDriver) {
    if wifi.is_started().unwrap_or(false) {
        let _ = wifi.disconnect();
        let _ = wifi.stop();
    }
}

/// Start the station with the committed configuration. `WPA3Personal` / `WPA2Personal` are
/// minimum-security thresholds: an access point offering less is not joined.
///
/// Enterprise modes (REQ-ENT-004): the wrapper's `AuthMethod` has no WPA3-Enterprise variant, so
/// both enterprise modes use `WPA2Enterprise` as the threshold. WPA3-Enterprise 192-bit
/// additionally requires protected management frames and switches the supplicant to Suite-B
/// ciphers (`platform::enterprise_configure`); that no WPA2-Enterprise access point is accepted in
/// that mode is verified by HAT-21, not assumed.
fn start_wifi(wifi: &mut WifiDriver, config: &DeviceConfig) -> Result<()> {
    let security = select_security(config.mode, &config.password)
        .ok_or_else(|| anyhow!("no valid Wi-Fi security configuration"))?;
    let auth_method = match security {
        WifiSecurity::Open => AuthMethod::None,
        WifiSecurity::Wpa2Personal => AuthMethod::WPA2Personal,
        WifiSecurity::Wpa3Personal => AuthMethod::WPA3Personal,
        WifiSecurity::Wpa2Enterprise | WifiSecurity::Wpa3Enterprise192 => {
            AuthMethod::WPA2Enterprise
        }
    };
    let mut client_config = ClientConfiguration {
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
    };
    if security == WifiSecurity::Wpa3Enterprise192 {
        client_config.pmf_cfg = PmfConfiguration::Capable { required: true };
    }
    log::info!(
        "Starting Wi-Fi: SSID '{}', security {:?}",
        config.ssid,
        security
    );
    wifi.set_configuration(&Configuration::Client(client_config))?;
    match &config.enterprise {
        Some(enterprise) => {
            let setup = platform::EnterpriseSetup {
                identity: &enterprise.identity,
                client_certificate_pem: enterprise.client_certificate_pem(),
                ca_pem: enterprise.ca_pem(),
                key_pem: &enterprise.key_pem,
                key_passphrase: &enterprise.key_passphrase,
                suite_b_192: security == WifiSecurity::Wpa3Enterprise192,
            };
            platform::enterprise_configure(&setup).map_err(|code| {
                anyhow!("the supplicant rejected the enterprise credentials (esp_err {code})")
            })?;
            platform::enterprise_enable().map_err(|code| {
                anyhow!("enabling enterprise authentication failed (esp_err {code})")
            })?;
        }
        None if security.is_enterprise() => {
            return Err(anyhow!("enterprise mode without enterprise credentials"));
        }
        None => {}
    }
    wifi.start()?;
    Ok(())
}

/// REQ-REL-001: connect with exponential back-off so a wrong passphrase or a missing access point
/// is not retried at full speed. Returns whether the station is connected and its IPv4 address.
fn supervise_wifi(
    wifi: &mut WifiDriver,
    config: &DeviceConfig,
    backoff: &mut Backoff,
    now_ms: u64,
) -> (bool, Option<String>) {
    if wifi.is_connected().unwrap_or(false) {
        backoff.on_success();
        let ip = wifi
            .wifi()
            .sta_netif()
            .get_ip_info()
            .ok()
            .map(|info| info.ip.to_string());
        return (true, ip);
    }
    if !backoff.ready(now_ms) {
        return (false, None);
    }
    log::warn!(
        "Wi-Fi disconnected; attempting to connect to '{}'...",
        config.ssid
    );
    let attempt = wifi.connect().and_then(|()| wifi.wait_netif_up());
    match attempt {
        Ok(()) => {
            backoff.on_success();
            let ip = wifi
                .wifi()
                .sta_netif()
                .get_ip_info()
                .ok()
                .map(|info| info.ip.to_string());
            log::info!("Wi-Fi connected");
            (true, ip)
        }
        Err(err) => {
            let delay_ms = backoff.on_failure(now_ms);
            log::warn!(
                "Wi-Fi connect failed ({err:?}); next attempt in {} s",
                delay_ms / 1000
            );
            (false, None)
        }
    }
}

// --- Telemetry --------------------------------------------------------------------------------------------

/// POST one telemetry sample. HTTPS certificates are validated against the ESP-IDF certificate
/// bundle (see `sdkconfig.defaults`); only 2xx is success. The collector must not answer with
/// redirects (see `contracts/http-telemetry-contract.json` and HAT-5).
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

// --- Entry point ----------------------------------------------------------------------------------------------

pub fn run() -> Result<()> {
    esp_idf_svc::sys::link_patches();
    EspLogger::initialize_default();

    let peripherals = Peripherals::take()?;
    let sys_loop = EspSystemEventLoop::take()?;
    let nvs_partition: NvsPartition = EspDefaultNvsPartition::take()?;
    let epoch = Instant::now();

    let provisioning: SharedProvisioning =
        Arc::new(Mutex::new(load_provisioning(nvs_partition.clone())?));
    let guard: SharedGuard = Arc::new(Mutex::new(PairingGuard::new()));
    let ctx = BleContext::new(
        Arc::clone(&provisioning),
        Arc::clone(&guard),
        nvs_partition.clone(),
        epoch,
    );
    let initial_status = format_status(&lock_prov(&provisioning), false, None);
    let mut ble = Ble::start(&ctx, &initial_status)?;

    spawn_hmi(Arc::clone(&provisioning), epoch)?;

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
    let mut backoff = Backoff::for_reconnect();
    let mut loop_count: u32 = 0;
    let mut latest_tick: Option<u32> = None;
    let mut link_connected = false;
    let mut link_ip: Option<String> = None;

    loop {
        FreeRtos::delay_ms(MAIN_LOOP_PERIOD_MS);
        let now_ms = ctx.now_ms();
        loop_count = loop_count.wrapping_add(1);
        while let Ok(tick) = tick_rx.try_recv() {
            latest_tick = Some(tick);
        }

        // --- BLE housekeeping: every loop, so a commit or a lock-out takes effect within 500 ms.
        let (state, config) = {
            let prov = lock_prov(&provisioning);
            (prov.state(), prov.config().cloned())
        };
        let may_advertise = state == ProvisioningState::Unprovisioned && ctx.advertising_allowed();
        ble.advertising(may_advertise);
        if state != ProvisioningState::Unprovisioned {
            ble.disconnect_all();
        }
        if ctx.take_rotate_request() {
            ble.rotate_passkey();
        }
        if config.is_none() && wifi_started {
            // Factory reset wiped the configuration while the station was running.
            stop_wifi(&mut wifi);
            wifi_started = false;
            link_connected = false;
            link_ip = None;
        }
        let status = format_status(
            &lock_prov(&provisioning),
            link_connected,
            link_ip.as_deref(),
        );
        ble.set_status(&status);

        if !loop_count.is_multiple_of(SERVICE_EVERY_N_LOOPS) {
            continue;
        }
        let Some(config) = config else {
            continue;
        };

        // --- Service cycle (every 5 s): Wi-Fi supervision and telemetry. Errors here must never
        // end the main loop (remote-triggered denial of service).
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
        (link_connected, link_ip) = supervise_wifi(&mut wifi, &config, &mut backoff, now_ms);

        let time_synced = matches!(sntp.get_sync_status(), SyncStatus::Completed);
        if should_post_telemetry(link_connected, time_synced, &config.telemetry_url) {
            if let Some(tick) = latest_tick.take() {
                if let Err(err) = post_telemetry(&config.telemetry_url, tick) {
                    log::warn!("HTTP telemetry failed for tick #{tick}: {err:?}");
                }
            }
        }
    }
}
