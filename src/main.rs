use anyhow::Result;
use core::convert::TryInto;
use embedded_svc::http::client::Client;
use embedded_svc::io::Write;
use embedded_svc::wifi::{AuthMethod, ClientConfiguration, Configuration};
use esp32_nimble::utilities::mutex::Mutex as NimbleMutex;
use esp32_nimble::{uuid128, BLEAdvertisementData, BLECharacteristic, BLEDevice, NimbleProperties};
use esp_idf_svc::eventloop::EspSystemEventLoop;
use esp_idf_svc::hal::delay::FreeRtos;
use esp_idf_svc::hal::gpio::{Level, PinDriver};
use esp_idf_svc::hal::peripherals::Peripherals;
use esp_idf_svc::http::client::{Configuration as HttpConfiguration, EspHttpConnection};
use esp_idf_svc::log::EspLogger;
use esp_idf_svc::nvs::{EspDefaultNvsPartition, EspNvs, EspNvsPartition, NvsDefault};
use esp_idf_svc::wifi::{BlockingWifi, EspWifi};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;

const NVS_NAMESPACE: &str = "app_cfg";
const KEY_WIFI_SSID: &str = "wifi_ssid";
const KEY_WIFI_PASS: &str = "wifi_pass";
const KEY_TELEMETRY_URL: &str = "telem_url";
const DEVICE_ID: &str = "esp32c6-devkitc-1-n8";

const DEFAULT_SSID: &str = match option_env!("WIFI_SSID") {
    Some(val) => val,
    None => "",
};

const DEFAULT_PASS: &str = match option_env!("WIFI_PASS") {
    Some(val) => val,
    None => "",
};

const DEFAULT_TELEMETRY_URL: &str = match option_env!("TELEMETRY_URL") {
    Some(val) => val,
    None => "[http://192.168.1.100:8080/telemetry](http://192.168.1.100:8080/telemetry)",
};

const PROV_SERVICE_UUID: &str = "4fafc201-1fb5-459e-8fcc-c5c9c331914b";
const SSID_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26a8";
const PASS_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26a9";
const URL_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26aa";
const STATUS_CHAR_UUID: &str = "beb5483e-36e1-4688-b7f5-ea07361b26ab";

type SharedStatusChar = Arc<NimbleMutex<BLECharacteristic>>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RuntimeConfig {
    ssid: String,
    password: String,
    telemetry_url: String,
    revision: u64,
    dirty: bool,
}

fn normalize_ssid(raw: &str) -> String {
    raw.trim().to_string()
}

fn normalize_password(raw: &str) -> String {
    raw.trim_end_matches(&['\r', '\n'][..]).to_string()
}

fn normalize_telemetry_url(raw: &str) -> String {
    raw.trim().to_string()
}

fn select_auth_method(password: &str) -> AuthMethod {
    if password.is_empty() {
        AuthMethod::None
    } else {
        AuthMethod::WPA2Personal
    }
}

fn format_wifi_status(connected: bool, ssid: &str, ip: Option<&str>) -> String {
    if connected {
        match ip {
            Some(addr) if !addr.trim().is_empty() => format!("connected:{}", addr.trim()),
            _ => "connected".to_string(),
        }
    } else if ssid.trim().is_empty() {
        "disconnected".to_string()
    } else {
        format!("connecting:{}", ssid.trim())
    }
}

fn build_telemetry_payload(device: &str, tick: u32) -> String {
    format!(r#"{{"device":"{device}","tick":{tick}}}"#)
}

fn load_or_init_config(nvs_partition: EspNvsPartition<NvsDefault>) -> Result<RuntimeConfig> {
    let nvs = EspNvs::new(nvs_partition, NVS_NAMESPACE, true)?;

    let mut ssid_buf = [0u8; 64];
    let mut pass_buf = [0u8; 128];
    let mut url_buf = [0u8; 256];

    let ssid = match nvs.get_str(KEY_WIFI_SSID, &mut ssid_buf)? {
        Some(val) => val.to_string(),
        None => {
            nvs.set_str(KEY_WIFI_SSID, DEFAULT_SSID)?;
            DEFAULT_SSID.to_string()
        }
    };

    let password = match nvs.get_str(KEY_WIFI_PASS, &mut pass_buf)? {
        Some(val) => val.to_string(),
        None => {
            nvs.set_str(KEY_WIFI_PASS, DEFAULT_PASS)?;
            DEFAULT_PASS.to_string()
        }
    };

    let telemetry_url = match nvs.get_str(KEY_TELEMETRY_URL, &mut url_buf)? {
        Some(val) => val.to_string(),
        None => {
            nvs.set_str(KEY_TELEMETRY_URL, DEFAULT_TELEMETRY_URL)?;
            DEFAULT_TELEMETRY_URL.to_string()
        }
    };

    log::info!(
        "Loaded NVS config: ssid='{}', telemetry_url='{}'",
        ssid,
        telemetry_url
    );

    Ok(RuntimeConfig {
        ssid,
        password,
        telemetry_url,
        revision: 1,
        dirty: false,
    })
}

fn save_config_to_nvs(
    nvs_partition: &EspNvsPartition<NvsDefault>,
    cfg: &RuntimeConfig,
) -> Result<()> {
    let nvs = EspNvs::new(nvs_partition.clone(), NVS_NAMESPACE, true)?;
    nvs.set_str(KEY_WIFI_SSID, &cfg.ssid)?;
    nvs.set_str(KEY_WIFI_PASS, &cfg.password)?;
    nvs.set_str(KEY_TELEMETRY_URL, &cfg.telemetry_url)?;
    log::info!(
        "Persisted config to NVS (rev {}): ssid='{}', telemetry_url='{}'",
        cfg.revision,
        cfg.ssid,
        cfg.telemetry_url
    );
    Ok(())
}

fn publish_ble_status(status_char: &SharedStatusChar, status_msg: &str, last_status: &mut String) {
    if last_status == status_msg {
        return;
    }

    if let Ok(mut ch) = status_char.lock() {
        ch.set_value(status_msg.as_bytes());
        ch.notify();
        *last_status = status_msg.to_string();
        log::info!("BLE status updated: {status_msg}");
    }
}

fn start_ble_provisioning(config_state: Arc<Mutex<RuntimeConfig>>) -> Result<SharedStatusChar> {
    let ble_device = BLEDevice::take();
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

    let service = server.create_service(uuid128!(PROV_SERVICE_UUID));

    // 1. SSID characteristic (Write)
    {
        let state = Arc::clone(&config_state);
        let mut ssid_char = service
            .lock()
            .create_characteristic(uuid128!(SSID_CHAR_UUID), NimbleProperties::WRITE);
        ssid_char
            .lock()
            .on_write(move |args| match core::str::from_utf8(args.recv_data()) {
                Ok(val) => {
                    let trimmed = normalize_ssid(val);
                    if let Ok(mut cfg) = state.lock() {
                        cfg.ssid = trimmed;
                        cfg.revision = cfg.revision.wrapping_add(1);
                        cfg.dirty = true;
                        log::info!("BLE updated Wi-Fi SSID (rev {})", cfg.revision);
                    }
                }
                Err(_) => {
                    log::warn!("BLE SSID write was not valid UTF-8");
                }
            });
    }

    // 2. Password characteristic (Write)
    {
        let state = Arc::clone(&config_state);
        let mut pass_char = service
            .lock()
            .create_characteristic(uuid128!(PASS_CHAR_UUID), NimbleProperties::WRITE);
        pass_char
            .lock()
            .on_write(move |args| match core::str::from_utf8(args.recv_data()) {
                Ok(val) => {
                    let password = normalize_password(val);
                    if let Ok(mut cfg) = state.lock() {
                        cfg.password = password;
                        cfg.revision = cfg.revision.wrapping_add(1);
                        cfg.dirty = true;
                        log::info!("BLE updated Wi-Fi password (rev {})", cfg.revision);
                    }
                }
                Err(_) => {
                    log::warn!("BLE password write was not valid UTF-8");
                }
            });
    }

    // 3. Telemetry URL characteristic (Read + Write)
    {
        let state = Arc::clone(&config_state);
        let initial_url = config_state
            .lock()
            .map(|c| c.telemetry_url.clone())
            .unwrap_or_default();
        let mut url_char = service.lock().create_characteristic(
            uuid128!(URL_CHAR_UUID),
            NimbleProperties::READ | NimbleProperties::WRITE,
        );
        url_char.lock().set_value(initial_url.as_bytes());
        url_char
            .lock()
            .on_write(move |args| match core::str::from_utf8(args.recv_data()) {
                Ok(val) => {
                    let trimmed = normalize_telemetry_url(val);
                    if let Ok(mut cfg) = state.lock() {
                        cfg.telemetry_url = trimmed.clone();
                        cfg.revision = cfg.revision.wrapping_add(1);
                        cfg.dirty = true;
                        log::info!(
                            "BLE updated telemetry URL to {trimmed} (rev {})",
                            cfg.revision
                        );
                    }
                }
                Err(_) => {
                    log::warn!("BLE telemetry URL write was not valid UTF-8");
                }
            });
    }

    // 4. Wi-Fi Status characteristic (Read + Notify)
    let status_char: SharedStatusChar = {
        let ch = service.lock().create_characteristic(
            uuid128!(STATUS_CHAR_UUID),
            NimbleProperties::READ | NimbleProperties::NOTIFY,
        );
        ch.lock().set_value(b"disconnected");
        ch // or Arc::new(ch) if `ch` is not already wrapped in `Arc`
    };

    let adv = ble_device.get_advertising();
    adv.lock().set_data(
        BLEAdvertisementData::new()
            .name("ESP32C6-PROV")
            .add_service_uuid(uuid128!(PROV_SERVICE_UUID)),
    )?;
    adv.lock().start()?;

    log::info!("BLE provisioning advertising as ESP32C6-PROV");
    Ok(status_char)
}

fn apply_wifi_config_if_needed(
    wifi: &mut BlockingWifi<EspWifi<'static>>,
    desired: &RuntimeConfig,
    applied_rev: &mut u64,
    status_char: &SharedStatusChar,
    last_status: &mut String,
) -> Result<()> {
    if *applied_rev == desired.revision {
        return Ok(());
    }

    if desired.ssid.is_empty() {
        log::info!("No Wi-Fi SSID configured yet; write SSID via BLE to start station.");
        if wifi.is_started()? {
            let _ = wifi.disconnect();
            let _ = wifi.stop();
        }
        let status_msg = format_wifi_status(false, "", None);
        publish_ble_status(status_char, &status_msg, last_status);
        *applied_rev = desired.revision;
        return Ok(());
    }

    let auth_method = select_auth_method(&desired.password);

    let wifi_config = Configuration::Client(ClientConfiguration {
        ssid: desired
            .ssid
            .as_str()
            .try_into()
            .map_err(|_| anyhow::anyhow!("SSID exceeds maximum length"))?,
        bssid: None,
        auth_method,
        password: desired
            .password
            .as_str()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Password exceeds maximum length"))?,
        channel: None,
        ..Default::default()
    });

    log::info!(
        "Applying Wi-Fi config for SSID '{}' (rev {})",
        desired.ssid,
        desired.revision
    );

    if wifi.is_started()? {
        let _ = wifi.disconnect();
        let _ = wifi.stop();
    }

    wifi.set_configuration(&wifi_config)?;
    wifi.start()?;
    let status_msg = format_wifi_status(false, &desired.ssid, None);
    publish_ble_status(status_char, &status_msg, last_status);
    *applied_rev = desired.revision;
    Ok(())
}

fn ensure_wifi_connected(
    wifi: &mut BlockingWifi<EspWifi<'static>>,
    ssid: &str,
    status_char: &SharedStatusChar,
    last_status: &mut String,
) -> Result<()> {
    if !wifi.is_started()? || ssid.is_empty() {
        let status_msg = format_wifi_status(false, "", None);
        publish_ble_status(status_char, &status_msg, last_status);
        return Ok(());
    }

    if wifi.is_connected()? {
        let ip_info = wifi.wifi().sta_netif().get_ip_info()?;
        let ip_str = ip_info.ip.to_string();
        let msg = format_wifi_status(true, ssid, Some(&ip_str));
        publish_ble_status(status_char, &msg, last_status);
        return Ok(());
    }

    let connecting_msg = format_wifi_status(false, ssid, None);
    publish_ble_status(status_char, &connecting_msg, last_status);
    log::warn!("Wi-Fi disconnected; attempting to connect to '{ssid}'...");

    if let Err(err) = wifi.connect() {
        log::warn!("wifi.connect() failed: {err:?}");
        let disc_msg = format_wifi_status(false, "", None);
        publish_ble_status(status_char, &disc_msg, last_status);
        return Ok(());
    }

    if let Err(err) = wifi.wait_netif_up() {
        log::warn!("wifi.wait_netif_up() failed: {err:?}");
        let disc_msg = format_wifi_status(false, "", None);
        publish_ble_status(status_char, &disc_msg, last_status);
        return Ok(());
    }

    let ip_info = wifi.wifi().sta_netif().get_ip_info()?;
    log::info!("Wi-Fi connected! IP info: {ip_info:?}");
    let ip_str = ip_info.ip.to_string();
    let msg = format_wifi_status(true, ssid, Some(&ip_str));
    publish_ble_status(status_char, &msg, last_status);
    Ok(())
}

fn post_telemetry(url: &str, tick: u32) -> Result<()> {
    let trimmed_url = normalize_telemetry_url(url);
    if trimmed_url.is_empty() {
        return Ok(());
    }

    let payload = build_telemetry_payload(DEVICE_ID, tick);
    let payload_bytes = payload.as_bytes();
    let content_len = payload_bytes.len().to_string();

    let http_cfg = HttpConfiguration {
        use_global_ca_store: false,
        ..Default::default()
    };

    let conn = EspHttpConnection::new(&http_cfg)?;
    let mut client = Client::wrap(conn);

    let headers = [
        ("Content-Type", "application/json"),
        ("Content-Length", content_len.as_str()),
    ];

    let mut request = client.post(&trimmed_url, &headers)?;
    request.write_all(payload_bytes)?;
    request.flush()?;

    let response = request.submit()?;
    let status = response.status();
    log::info!("HTTP POST to {trimmed_url} (tick #{tick}) -> status {status}");
    Ok(())
}

fn main() -> Result<()> {
    esp_idf_svc::sys::link_patches();
    EspLogger::initialize_default();

    let peripherals = Peripherals::take()?;
    let sys_loop = EspSystemEventLoop::take()?;
    let nvs_partition = EspDefaultNvsPartition::take()?;

    let initial_cfg = load_or_init_config(nvs_partition.clone())?;
    let config_state = Arc::new(Mutex::new(initial_cfg));

    let status_char = start_ble_provisioning(Arc::clone(&config_state))?;
    let mut last_status = String::from("disconnected");

    // Use GPIO4 rather than strapping pin GPIO8 (wired to the onboard RGB LED on DevKitC-1)
    let mut gpio_out = PinDriver::output(peripherals.pins.gpio4)?;
    gpio_out.set_level(Level::Low)?;

    let (tick_tx, tick_rx) = mpsc::channel::<u32>();

    // Spawn a background FreeRTOS task via std::thread
    let _worker = thread::Builder::new()
        .name("freertos_worker".into())
        .stack_size(4096)
        .spawn(move || {
            let mut tick: u32 = 0;
            loop {
                tick = tick.wrapping_add(1);
                log::info!("FreeRTOS worker tick #{tick}");
                let _ = tick_tx.send(tick);
                FreeRtos::delay_ms(2000);
            }
        })?;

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
        gpio_out.toggle()?;
        FreeRtos::delay_ms(500);
        loop_count = loop_count.wrapping_add(1);

        while let Ok(tick) = tick_rx.try_recv() {
            latest_tick = Some(tick);
        }

        if loop_count % 10 == 0 {
            let snapshot = {
                let mut guard = config_state.lock().expect("config mutex poisoned");
                if guard.dirty {
                    if let Err(err) = save_config_to_nvs(&nvs_partition, &guard) {
                        log::warn!("Failed to persist config to NVS: {err:?}");
                    } else {
                        guard.dirty = false;
                    }
                }
                guard.clone()
            };

            apply_wifi_config_if_needed(
                &mut wifi,
                &snapshot,
                &mut applied_rev,
                &status_char,
                &mut last_status,
            )?;
            ensure_wifi_connected(&mut wifi, &snapshot.ssid, &status_char, &mut last_status)?;

            if wifi.is_connected()? {
                if let Some(tick) = latest_tick.take() {
                    if let Err(err) = post_telemetry(&snapshot.telemetry_url, tick) {
                        log::warn!("HTTP telemetry failed for tick #{tick}: {err:?}");
                    }
                }
            } else {
                FreeRtos::delay_ms(2000);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_inputs() {
        assert_eq!(normalize_ssid("  MyNetwork \r\n"), "MyNetwork");
        assert_eq!(normalize_password("s3cr3t! \r\n"), "s3cr3t! ");
        assert_eq!(
            normalize_telemetry_url(
                "  [http://192.168.1.50:8080/telemetry](http://192.168.1.50:8080/telemetry)\n"
            ),
            "[http://192.168.1.50:8080/telemetry](http://192.168.1.50:8080/telemetry)"
        );
    }

    #[test]
    fn test_auth_method_selection() {
        assert_eq!(select_auth_method(""), AuthMethod::None);
        assert_eq!(select_auth_method("pass1234"), AuthMethod::WPA2Personal);
    }

    #[test]
    fn test_format_wifi_status_states() {
        assert_eq!(format_wifi_status(false, "", None), "disconnected");
        assert_eq!(format_wifi_status(false, "LabAP", None), "connecting:LabAP");
        assert_eq!(
            format_wifi_status(true, "LabAP", Some("192.168.1.42")),
            "connected:192.168.1.42"
        );
    }

    #[test]
    fn test_build_telemetry_payload_contract() {
        assert_eq!(
            build_telemetry_payload(DEVICE_ID, 7),
            r#"{"device":"esp32c6-devkitc-1-n8","tick":7}"#
        );
    }
}
