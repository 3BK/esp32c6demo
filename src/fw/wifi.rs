//! The Wi-Fi station: personal modes and EAP-TLS enterprise, with exponential back-off, on
//! `esp-radio` and `embassy-net` (REQ-SEC-002, REQ-ENT-004, REQ-REL-001, REQ-RAII-004).
//!
//! What to join and at which security level is decided by the library (`status::select_security`);
//! this file maps it to `esp-radio` configuration values and keeps the station connected.
//!
//! The enterprise key: the sealed record is opened by the vault, the plain PKCS#8 DER goes to the
//! supplicant, and the opened copy is dropped (scrubbed) at once. If `esp-radio` takes `'static`
//! slices for the certificate and key, the buffers live in a `StaticCell` for the rest of the boot (no
//! `Box::leak`); the chip restarts at every personality reset, which is the only way the credentials
//! can change. The driver's own copies cannot be scrubbed (R-33).
//!
//! Seen in the esp-hal `embassy_dhcp` example: `esp_radio::wifi::{AuthenticationMethodConfig, Config,
//! ControllerConfig, Interface, WifiController, sta::StationConfig}`, `Config::Station(StationConfig::
//! default().with_ssid(..).with_authentication(AuthenticationMethodConfig::Wpa2Personal(password)))`.
//! Corrected from the first firmware build (esp-radio 1.0.0-rc.0): `Interface` has no lifetime and is a
//! singleton (`Interface::station()`); `WifiController::new` returns the controller only; there is no
//! `start_async` / `stop_async` (the driver starts with the controller and stops when it is dropped);
//! `connect_async` returns the connection info; **`AuthenticationMethodConfig` has no WPA3-Personal
//! variant**, so mode `wpa3` fails closed (R49).
//! UNVERIFIED: the whole enterprise configuration type
//! (`EapStationConfig` and `Config::EapStation` are guesses from the file `wifi/sta/eap.rs`; in
//! esp-radio 0.17 the type was `EapClientConfig` with `with_identity`, `with_ca_cert`, ...), how
//! certificate and key are passed, PMF-required, `WifiController::{set_config, start_async,
//! connect_async, disconnect_async, stop_async, wait_for_disconnect_async}`, `embassy_net::new`.
use core::sync::atomic::Ordering;

use embassy_futures::select::{Either, select};
use embassy_net::{Runner, Stack};
use embassy_time::{Duration, Timer, with_timeout};
use esp_radio::wifi::{AuthenticationMethodConfig, Config, WifiController, sta::StationConfig};
use esp32c6_embassy_demo::config::{DeviceConfig, ProvisioningState};
use esp32c6_embassy_demo::guard::Backoff;
use esp32c6_embassy_demo::secret::SecretBytes;
use esp32c6_embassy_demo::status::{WifiSecurity, select_security};
use esp32c6_embassy_demo::vault::open_enterprise_key;
use esp32c6_embassy_demo::watchdog::Task;

use super::shared::{LinkState, Shared};

/// Why the station could not be configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    NoSecurityConfiguration,
    Ssid,
    Password,
    EnterpriseWithoutKey,
    /// The committed mode is `wpa3`, and esp-radio 1.0.0-rc.0 cannot configure a WPA3-Personal station:
    /// its `AuthenticationMethodConfig` has `Open`, `Wep`, `Wpa`, `Wpa2Personal` and `WpaWpa2Personal`
    /// only (upstream issue esp-rs/esp-hal#1600 is still open). The station refuses rather than fall back
    /// to WPA2, which would be the silent downgrade REQ-SEC-002 forbids (R49).
    Wpa3PersonalUnsupported,
}

/// Map the committed configuration to an `esp-radio` configuration. `key_der` is the opened enterprise
/// private key (an enterprise mode needs it; a personal mode has none).
pub fn station_config(
    config: &DeviceConfig,
    key_der: Option<&SecretBytes>,
) -> Result<Config, SetupError> {
    let security = select_security(config.mode, config.password.expose())
        .ok_or(SetupError::NoSecurityConfiguration)?;
    let ssid = config
        .ssid
        .as_str()
        .try_into()
        .map_err(|_| SetupError::Ssid)?;
    let station = StationConfig::default().with_ssid(ssid);
    let password = || {
        config
            .password
            .expose()
            .try_into()
            .map_err(|_| SetupError::Password)
    };
    match security {
        WifiSecurity::Wpa2Personal => Ok(Config::Station(
            station.with_authentication(AuthenticationMethodConfig::Wpa2Personal(password()?)),
        )),
        WifiSecurity::Wpa3Personal => Err(SetupError::Wpa3PersonalUnsupported),
        WifiSecurity::Open => Ok(Config::Station(station)),
        WifiSecurity::Wpa2Enterprise | WifiSecurity::Wpa3Enterprise192 => {
            let key = key_der.ok_or(SetupError::EnterpriseWithoutKey)?;
            enterprise_config(config, key, security == WifiSecurity::Wpa3Enterprise192)
        }
    }
}

/// UNVERIFIED (see the file header): the enterprise configuration of `esp-radio`. The inputs are the
/// identity, the whole chain as the client certificate, every certificate after the leaf as the
/// trust anchors (`ca_pem`), the key as plain PKCS#8 DER, and for WPA3-Enterprise 192-bit protected
/// management frames required and Suite-B certification.
fn enterprise_config(
    config: &DeviceConfig,
    key_der: &SecretBytes,
    suite_b_192: bool,
) -> Result<Config, SetupError> {
    let Some(enterprise) = config.enterprise.as_ref() else {
        return Err(SetupError::EnterpriseWithoutKey);
    };
    let _ = (
        enterprise.client_certificate_pem(),
        enterprise.ca_pem(),
        key_der,
        suite_b_192,
    );
    // Fill in with the EAP configuration type of the esp-radio release in use. Until then the
    // enterprise modes cannot start (the device reports `connecting` and the log says why), which is
    // the safe failure: it never joins an enterprise network with a weaker method.
    Err(SetupError::NoSecurityConfiguration)
}

#[embassy_executor::task]
pub async fn net_task(mut runner: Runner<'static, esp_radio::wifi::Interface>) {
    runner.run().await;
}

/// Keep the station connected while the device is locked; leave and stop when asked to.
#[embassy_executor::task]
pub async fn wifi_task(
    shared: &'static Shared,
    mut controller: WifiController<'static>,
    stack: Stack<'static>,
) {
    let mut backoff = Backoff::for_reconnect();
    let mut started = false;
    loop {
        shared.beat(Task::Wifi);
        if shared.radio_stop.load(Ordering::Acquire) {
            let _ = controller.disconnect_async().await;
            // esp-radio 1.0 has no stop call: dropping the controller deinitialises the Wi-Fi driver.
            drop(controller);
            shared.link.lock(|link| link.set(LinkState::default()));
            shared.radio_stopped.signal(());
            // The chip restarts: nothing more to do.
            loop {
                shared.beat(Task::Wifi);
                Timer::after(Duration::from_secs(1)).await;
            }
        }
        if !started {
            let config = {
                let prov = shared.prov.lock().await;
                if prov.state() != ProvisioningState::Locked {
                    None
                } else {
                    prov.config().cloned()
                }
            };
            let Some(config) = config else {
                Timer::after(Duration::from_millis(500)).await;
                continue;
            };
            // The vault opens the sealed key; the opened copy is dropped (scrubbed) at the end of
            // this block, after the driver has been given its own.
            let key = match &config.enterprise {
                Some(enterprise) => {
                    let mut vault = shared.vault.lock().await;
                    match open_enterprise_key(&mut *vault, &enterprise.sealed_key) {
                        Ok(key) => Some(key),
                        Err(error) => {
                            log::error!("The vault could not open the enterprise key: {error}");
                            Timer::after(Duration::from_secs(5)).await;
                            continue;
                        }
                    }
                }
                None => None,
            };
            let radio_config = match station_config(&config, key.as_ref()) {
                Ok(radio_config) => radio_config,
                Err(SetupError::Wpa3PersonalUnsupported) => {
                    log::error!(
                        "Mode wpa3 cannot be used: this esp-radio release has no WPA3-Personal station \
                         configuration, and the device does not fall back to WPA2 (R49). Re-provision with \
                         mode wpa2 after a personality reset if WPA2 is acceptable."
                    );
                    Timer::after(Duration::from_secs(60)).await;
                    continue;
                }
                Err(error) => {
                    log::error!("The station cannot be configured: {error:?}");
                    Timer::after(Duration::from_secs(5)).await;
                    continue;
                }
            };
            if let Err(error) = controller.set_config(&radio_config) {
                log::error!("Setting the Wi-Fi configuration failed: {error:?}");
                Timer::after(Duration::from_secs(5)).await;
                continue;
            }
            // esp-radio 1.0 starts the driver when the controller is created; `set_config` applies the
            // station configuration.
            started = true;
            // The driver has its own copy now: clear the shared state's copy of a personal
            // passphrase (REQ-RAII-006). An enterprise configuration holds no secret to clear.
            shared.prov.lock().await.release_secrets();
        }
        let now = Shared::uptime_ms();
        if !backoff.ready(now) {
            Timer::after(Duration::from_millis(500)).await;
            continue;
        }
        log::info!("Wi-Fi: connecting");
        // The connect can take long (EAP-TLS computes P-384 in software): wake up every second to
        // report to the supervisor, and give up after 30 s.
        let attempt = with_timeout(Duration::from_secs(30), async {
            let connect = controller.connect_async();
            let ticker = async {
                loop {
                    shared.beat(Task::Wifi);
                    Timer::after(Duration::from_secs(1)).await;
                }
            };
            match select(connect, ticker).await {
                Either::First(result) => result,
                Either::Second(()) => unreachable!("the ticker never ends"),
            }
        })
        .await;
        match attempt {
            Ok(Ok(_connected)) => {
                backoff.on_success();
                stack.wait_config_up().await;
                let ipv4 = stack
                    .config_v4()
                    .map(|config| config.address.address().octets());
                shared.link.lock(|link| {
                    link.set(LinkState {
                        connected: true,
                        ipv4,
                    })
                });
                log::info!("Wi-Fi: connected");
                // Stay here until the link drops, reporting every second.
                loop {
                    shared.beat(Task::Wifi);
                    if shared.radio_stop.load(Ordering::Acquire) {
                        break;
                    }
                    match with_timeout(
                        Duration::from_secs(1),
                        controller.wait_for_disconnect_async(),
                    )
                    .await
                    {
                        Ok(_) => break,
                        Err(_) => continue,
                    }
                }
                shared.link.lock(|link| link.set(LinkState::default()));
            }
            _ => {
                let delay_ms = backoff.on_failure(Shared::uptime_ms());
                log::warn!(
                    "Wi-Fi: connect failed; next attempt in {} s",
                    delay_ms / 1000
                );
                shared.link.lock(|link| link.set(LinkState::default()));
            }
        }
    }
}
