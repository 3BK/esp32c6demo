//! BLE adapter built on the `esp32-nimble` crate (the default).
//!
//! All rules (access, validation, ATT errors, lifecycle) are in `esp32c6_freertos_demo::gatt`; this
//! file only registers the characteristics and forwards events to [`BleContext`]. It keeps the
//! esp-idf-svc 0.53 / esp-idf-sys 0.38 line (`esp32-nimble` 0.13 requires `esp-idf-svc ^0.53`).
//! `docs/BLE-LAYER.md` explains when and how to replace it with `ble_idf.rs`.

use std::sync::Arc;

use anyhow::Result;
use esp32_nimble::enums::{AuthReq, SecurityIOCap};
use esp32_nimble::utilities::mutex::Mutex as NimbleMutex;
use esp32_nimble::{
    BLEAdvertisementData, BLECharacteristic, BLEDevice, BleUuid, NimbleProperties, uuid128,
};

use esp32c6_freertos_demo::contract::ADVERTISED_NAME;
use esp32c6_freertos_demo::gatt::{Characteristic, LinkSecurity};

use crate::ble_common::{BleContext, BleTransport, announce_passkey};
use crate::platform;

/// LE Secure Connections pairing produces a 128-bit key; legacy pairing is disabled in
/// `sdkconfig.defaults` (`CONFIG_BT_NIMBLE_SM_LEGACY=n`) and checked by CI.
const SC_KEY_BYTES: u8 = 16;

// The UUID literals below are checked against `contracts/` and `src/contract.rs` by
// `scripts/validate_contracts.py` (the `uuid128!` macro needs string literals).
fn service_uuid() -> BleUuid {
    uuid128!("4fafc201-1fb5-459e-8fcc-c5c9c331914b")
}

fn characteristic_uuid(characteristic: Characteristic) -> BleUuid {
    match characteristic {
        Characteristic::Ssid => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26a8"),
        Characteristic::Passphrase => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26a9"),
        Characteristic::TelemetryUrl => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26aa"),
        Characteristic::Status => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26ab"),
        Characteristic::Mode => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26ac"),
        Characteristic::Commit => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26ad"),
        Characteristic::Identity => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26ae"),
        Characteristic::EnterpriseChain => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26af"),
        Characteristic::EnterpriseKey => uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26b0"),
        Characteristic::EnterpriseKeyPassphrase => {
            uuid128!("beb5483e-36e1-4688-b7f5-ea07361b26b1")
        }
    }
}

/// Every characteristic requires an encrypted and authenticated link (REQ-SEC-004).
fn properties(characteristic: Characteristic) -> NimbleProperties {
    if characteristic.is_writable() {
        NimbleProperties::WRITE | NimbleProperties::WRITE_ENC | NimbleProperties::WRITE_AUTHEN
    } else {
        NimbleProperties::READ
            | NimbleProperties::READ_ENC
            | NimbleProperties::READ_AUTHEN
            | NimbleProperties::NOTIFY
    }
}

/// REQ-SEC-004, REQ-SEC-012: LE Secure Connections with MITM protection and **no bonding**, so no
/// authorisation outlives the passkey. The device has no display, so the passkey goes to the serial
/// console (IO capability `DisplayOnly`).
fn apply_security(ble_device: &mut BLEDevice, passkey: u32) {
    ble_device
        .security()
        .set_auth(AuthReq::Mitm | AuthReq::Sc)
        .set_passkey(passkey)
        .set_io_cap(SecurityIOCap::DisplayOnly);
}

pub struct WrapperBle {
    status: Arc<NimbleMutex<BLECharacteristic>>,
    last_status: String,
    advertising: bool,
}

impl WrapperBle {
    /// Create the service and its characteristics. Advertising is started later by the main loop,
    /// only while the device is unprovisioned and the pairing guard allows it.
    pub fn start(ctx: &BleContext, initial_status: &str) -> Result<Self> {
        let ble_device = BLEDevice::take();
        let passkey = platform::random_passkey();
        apply_security(ble_device, passkey);
        announce_passkey(passkey, "valid until the next reboot or pairing lock-out");

        let server = ble_device.get_server();
        {
            let ctx = ctx.clone();
            server.on_connect(move |_server, desc| {
                log::info!("BLE client connected: {:?}", desc.address());
                ctx.connected();
            });
        }
        {
            let ctx = ctx.clone();
            server.on_disconnect(move |desc, reason| {
                let secure = desc.encrypted() && desc.authenticated();
                log::info!(
                    "BLE client disconnected ({:?}, reason={:?}, secure link: {secure})",
                    desc.address(),
                    reason
                );
                ctx.disconnected(secure);
            });
        }

        let service = server.create_service(service_uuid());
        let mut status = None;
        for characteristic in Characteristic::ALL {
            let created = service.lock().create_characteristic(
                characteristic_uuid(characteristic),
                properties(characteristic),
            );
            if characteristic == Characteristic::Status {
                created.lock().set_value(initial_status.as_bytes());
                status = Some(created);
                continue;
            }
            let ctx = ctx.clone();
            created.lock().on_write(move |args| {
                let desc = args.desc();
                let link = LinkSecurity {
                    encrypted: desc.encrypted(),
                    authenticated: desc.authenticated(),
                    key_size: SC_KEY_BYTES,
                };
                let result = ctx.write(characteristic, link, args.recv_data());
                if let Err(code) = result {
                    args.reject_with_error_code(code);
                }
            });
        }
        let status = status.ok_or_else(|| anyhow::anyhow!("status characteristic missing"))?;

        // Name and 128-bit service UUID are set as one payload, as in the original firmware. A
        // legacy advertising payload holds 31 bytes and these two need 32, so a scanner may show
        // only one of them; HAT-18 checks it and docs/BLE-LAYER.md explains the fix.
        let advertising = ble_device.get_advertising();
        advertising.lock().set_data(
            BLEAdvertisementData::new()
                .name(ADVERTISED_NAME)
                .add_service_uuid(service_uuid()),
        )?;
        log::info!(
            "BLE service registered (esp32-nimble adapter); advertising is controlled by the main loop"
        );
        Ok(Self {
            status,
            last_status: String::new(),
            advertising: false,
        })
    }
}

impl BleTransport for WrapperBle {
    fn set_status(&mut self, text: &str) {
        if self.last_status == text {
            return;
        }
        let mut characteristic = self.status.lock();
        characteristic.set_value(text.as_bytes());
        characteristic.notify();
        self.last_status = text.to_string();
        log::info!("BLE status updated: {text}");
    }

    fn advertising(&mut self, on: bool) {
        let advertising = BLEDevice::take().get_advertising();
        if on {
            if !self.advertising {
                match advertising.lock().start() {
                    Ok(()) => {
                        self.advertising = true;
                        log::info!("BLE advertising started as {ADVERTISED_NAME}");
                    }
                    Err(err) => log::debug!("BLE advertising start: {err:?}"),
                }
            }
        } else {
            // Stopping is repeated every loop on purpose: the library may restart advertising by
            // itself after a disconnect, and the error for "not advertising" is irrelevant.
            if self.advertising {
                log::info!("BLE advertising stopped");
            }
            let _ = advertising.lock().stop();
            self.advertising = false;
        }
    }

    fn rotate_passkey(&mut self) {
        let passkey = platform::random_passkey();
        BLEDevice::take().security().set_passkey(passkey);
        announce_passkey(passkey, "rotated after a pairing lock-out");
    }
}
