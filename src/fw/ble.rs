//! The BLE adapter: `trouble-host` on the `esp-radio` BLE controller (REQ-GATT-001 to REQ-GATT-003,
//! REQ-SEC-004, REQ-SEC-009 to REQ-SEC-012, REQ-EMB-003).
//!
//! All rules are in `esp32c6_embassy_demo::gatt` (host-tested). This file declares the GATT server,
//! runs the advertise / connect loop, maps handles to [`Characteristic`]s, and forwards every read and
//! write to the profile. The link-security check is the profile's, on every read and write, because the
//! GATT attribute permissions of `trouble-host` are not relied on (UCA-2.2).
//!
//! Seen in the esp-hal `bas_peripheral` example: `BleConnector::new(peripherals.BT, Default::default())`,
//! `ExternalController::<_, 1>::new(connector)`, `HostResources<DefaultPacketPool, CONNECTIONS_MAX,
//! L2CAP_CHANNELS_MAX>`, `trouble_host::new(controller, &mut resources).set_random_address(address)`,
//! `stack.build()` -> `Host { peripheral, runner, .. }`, the `#[gatt_server]` / `#[gatt_service]` /
//! `#[characteristic]` macros. From the trouble documentation: `GattConnectionEvent::{Disconnected,
//! Gatt, PairingComplete}`, `GattEvent::{Read, Write}`, `event.handle()`, `event.data()`,
//! `event.accept()`, `event.reject(..)`, `Connection::{request_security, security_level,
//! set_bondable}` (a connection is not bondable by default, REQ-SEC-012).
//! Corrected from the first firmware builds (trouble-host 0.7): `HostResources` takes the controller type
//! first; `build()` returns the stack, whose `peripheral()` and `runner()` are methods; `notify` takes a third `bool`; the raw bytes of a `WriteEvent` are
//! private; `AdStructure` has no `ServiceUuids128` (the payloads are now built by
//! `gatt::encode_advertisement` / `encode_scan_response`, tested on the host).
//! UNVERIFIED: `WriteEvent::value(&characteristic)`, the meaning of `notify`'s `bool`, `stack.set_io_capabilities`, `IoCapabilities::DisplayOnly`, the passkey event
//! (`GattConnectionEvent::PassKeyDisplay`, `PassKey::value`), `AttErrorCode::new` and its constants,
//! `characteristic.set` / `.notify`, `Server::new_with_config`, `GapConfig`, `appearance`, the
//! `AdStructure` helpers and `LE_GENERAL_DISCOVERABLE`, the packet-pool MTU feature (writes of up to 512 bytes need an MTU of at least 515; clients
//! should use chunks of at most 244 bytes), and the exact signature of `ble_task`'s generic bounds.
use core::sync::atomic::Ordering;

use embassy_futures::select::{Either, select};
use embassy_time::{Duration, Timer};
use esp32c6_embassy_demo::config::ConfigError;
use esp32c6_embassy_demo::contract::{ADVERTISED_NAME, PBKDF2_SLICE_ITERATIONS};
use esp32c6_embassy_demo::gatt::{
    Characteristic, LinkSecurity, WriteOutcome, WritePlan, commit_outcome, config_rejection,
    encode_advertisement, encode_scan_response, handle_write_with_vault, plan_write,
};
use esp32c6_embassy_demo::kvstore::persist_config;
use esp32c6_embassy_demo::watchdog::Task;
use trouble_host::prelude::*;

use super::control::settle_connections;
use super::shared::{ConnectionScope, Shared};

/// The BLE controller of esp-radio behind the bt-hci adapter (bt-hci 0.9, see Cargo.toml).
pub type BleController = ExternalController<esp_radio::ble::controller::BleConnector<'static>, 1>;
/// One written value, as the GATT server stores it.
type Written = heapless::Vec<u8, WRITE_MAX>;

const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 2;
/// A status string is at most about 60 characters.
const STATUS_MAX: usize = 64;
/// The contract allows writes of up to 512 bytes.
const WRITE_MAX: usize = 512;

#[gatt_server]
struct Server {
    provisioning: ProvisioningService,
}

/// UUIDs: `contracts/ble-provisioning-contract.json` (the validator compares them).
#[gatt_service(uuid = "4fafc201-1fb5-459e-8fcc-c5c9c331914b")]
struct ProvisioningService {
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26a8", write)]
    ssid: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26a9", write)]
    passphrase: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26aa", write)]
    telemetry_url: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26ab", read, notify)]
    status: heapless::String<STATUS_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26ac", write)]
    mode: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26ad", write)]
    commit: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26ae", write)]
    identity: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26af", write)]
    enterprise_chain: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26b0", write)]
    enterprise_key: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26b1", write)]
    enterprise_key_passphrase: heapless::Vec<u8, WRITE_MAX>,
    #[characteristic(uuid = "beb5483e-36e1-4688-b7f5-ea07361b26b2", write)]
    enterprise_kek: heapless::Vec<u8, WRITE_MAX>,
}

/// The value of a write and the profile characteristic it was written to. trouble-host 0.7 keeps the raw
/// bytes of a `WriteEvent` private; the value is read through the characteristic (UNVERIFIED: the
/// `WriteEvent::value` accessor). `None` for a handle that is not a writable profile characteristic.
fn written_value<P: PacketPool>(
    server: &Server<'_>,
    write: &WriteEvent<'_, '_, P>,
) -> Option<(Characteristic, Written)> {
    let svc = &server.provisioning;
    let handle = write.handle();
    let pick = |gatt: &trouble_host::attribute::Characteristic<Written>, ours: Characteristic| {
        (gatt.handle == handle).then(|| write.value(gatt).ok().map(|value| (ours, value))).flatten()
    };
    pick(&svc.ssid, Characteristic::Ssid)
        .or_else(|| pick(&svc.passphrase, Characteristic::Passphrase))
        .or_else(|| pick(&svc.mode, Characteristic::Mode))
        .or_else(|| pick(&svc.telemetry_url, Characteristic::TelemetryUrl))
        .or_else(|| pick(&svc.commit, Characteristic::Commit))
        .or_else(|| pick(&svc.identity, Characteristic::Identity))
        .or_else(|| pick(&svc.enterprise_chain, Characteristic::EnterpriseChain))
        .or_else(|| pick(&svc.enterprise_key, Characteristic::EnterpriseKey))
        .or_else(|| pick(&svc.enterprise_key_passphrase, Characteristic::EnterpriseKeyPassphrase))
        .or_else(|| pick(&svc.enterprise_kek, Characteristic::EnterpriseKek))
}

/// Which profile characteristic an attribute handle belongs to.
fn characteristic_of(server: &Server<'_>, handle: u16) -> Option<Characteristic> {
    let svc = &server.provisioning;
    [
        (svc.ssid.handle, Characteristic::Ssid),
        (svc.passphrase.handle, Characteristic::Passphrase),
        (svc.mode.handle, Characteristic::Mode),
        (svc.telemetry_url.handle, Characteristic::TelemetryUrl),
        (svc.commit.handle, Characteristic::Commit),
        (svc.status.handle, Characteristic::Status),
        (svc.identity.handle, Characteristic::Identity),
        (svc.enterprise_chain.handle, Characteristic::EnterpriseChain),
        (svc.enterprise_key.handle, Characteristic::EnterpriseKey),
        (
            svc.enterprise_key_passphrase.handle,
            Characteristic::EnterpriseKeyPassphrase,
        ),
        (svc.enterprise_kek.handle, Characteristic::EnterpriseKek),
    ]
    .into_iter()
    .find(|(candidate, _)| *candidate == handle)
    .map(|(_, characteristic)| characteristic)
}

fn link_of<P: PacketPool>(conn: &GattConnection<'_, '_, P>) -> LinkSecurity {
    match conn.raw().security_level() {
        Ok(SecurityLevel::EncryptedAuthenticated) => LinkSecurity {
            encrypted: true,
            authenticated: true,
            // LE Secure Connections gives a 128-bit key; legacy pairing is not offered.
            key_size: 16,
        },
        Ok(SecurityLevel::Encrypted) => LinkSecurity {
            encrypted: true,
            authenticated: false,
            key_size: 16,
        },
        _ => LinkSecurity::NONE,
    }
}

/// One write, from the radio to the profile. A commit is run in stages with a yield between the
/// slices of the key decryption, so the BLE host, the reset button and the supervisor keep running
/// (REQ-EMB-001, REQ-EMB-003). Returns the ATT error code to send back on a rejection.
async fn handle_write(
    shared: &Shared,
    characteristic: Characteristic,
    link: LinkSecurity,
    data: &[u8],
) -> Result<(), u8> {
    let plan = {
        let prov = shared.prov.lock().await;
        plan_write(&prov, link, characteristic, data)
    };
    let outcome = match plan {
        WritePlan::Reject(rejection) => WriteOutcome::Rejected(rejection),
        WritePlan::Immediate => {
            let mut prov = shared.prov.lock().await;
            let mut vault = shared.vault.lock().await;
            let mut store = shared.store.lock().await;
            let protection = prov.key_protection();
            handle_write_with_vault(
                &mut prov,
                &mut *vault,
                link,
                characteristic,
                data,
                |config| persist_config(&mut store, config, protection),
            )
        }
        WritePlan::Commit => stepped_commit(shared).await,
    };
    match outcome {
        WriteOutcome::Staged { changed } => {
            log::info!("BLE staged {} (changed: {changed})", characteristic.name());
            Ok(())
        }
        WriteOutcome::Committed => {
            log::info!("Provisioning committed: the configuration is now locked");
            Ok(())
        }
        WriteOutcome::KekCreated => {
            log::info!("Vault: a key-encryption key was made for this connection");
            Ok(())
        }
        WriteOutcome::Rejected(rejection) => {
            log::warn!(
                "BLE write to {} rejected: {} (ATT error {})",
                characteristic.name(),
                rejection.reason.token(),
                rejection.att.code()
            );
            Err(rejection.att.code())
        }
    }
}

async fn stepped_commit(shared: &Shared) -> WriteOutcome {
    let prepared = {
        let prov = shared.prov.lock().await;
        prov.begin_commit()
    };
    let mut prepared = match prepared {
        Ok(prepared) => prepared,
        Err(error) => return config_rejection(error),
    };
    // No lock is held here: the reset task can take them while the key is being decrypted.
    while !prepared.step(PBKDF2_SLICE_ITERATIONS) {
        shared.beat(Task::Ble);
        if shared.reset_requested.load(Ordering::Acquire) {
            return config_rejection(ConfigError::Incomplete);
        }
        embassy_futures::yield_now().await;
    }
    let mut prov = shared.prov.lock().await;
    let mut vault = shared.vault.lock().await;
    let mut store = shared.store.lock().await;
    let protection = prov.key_protection();
    commit_outcome(prov.commit_prepared(&mut *vault, prepared, |config| {
        persist_config(&mut store, config, protection)
    }))
}

/// Serve one connection until the client leaves.
async fn serve<P: PacketPool>(
    server: &Server<'_>,
    conn: &GattConnection<'_, '_, P>,
    shared: &Shared,
) {
    let mut scope = ConnectionScope::new(shared);
    // Whatever an earlier connection left behind is discarded before this one may write.
    settle_connections(shared).await;
    // A connection is not bondable: nothing outlives the passkey (REQ-SEC-012).
    conn.raw().set_bondable(false).ok();
    conn.raw().request_security().ok();
    let mut notified = alloc::string::String::new();
    loop {
        shared.beat(Task::Ble);
        if shared.disconnect_requested.load(Ordering::Acquire) {
            break;
        }
        let status = shared.status();
        if status != notified {
            if let Ok(value) = heapless::String::<STATUS_MAX>::try_from(status.as_str()) {
                let _ = server.provisioning.status.set(server, &value);
                // trouble-host 0.7 takes a third, boolean argument (the compiler's report); `false`
                // is taken to mean a notification rather than an indication. UNVERIFIED (HAT-1).
                let _ = server.provisioning.status.notify(conn, &value, false).await;
            }
            notified = status;
        }
        // Wake up at least once a second to report to the supervisor.
        let event = match select(conn.next(), Timer::after(Duration::from_secs(1))).await {
            Either::First(event) => event,
            Either::Second(()) => continue,
        };
        match event {
            GattConnectionEvent::Disconnected { reason } => {
                log::info!("BLE client disconnected ({reason:?})");
                break;
            }
            GattConnectionEvent::PassKeyDisplay(passkey) => announce_passkey(passkey.value()),
            GattConnectionEvent::PairingComplete { security_level, .. } => {
                scope.mark_secure(matches!(
                    security_level,
                    SecurityLevel::EncryptedAuthenticated
                ));
            }
            GattConnectionEvent::Gatt { event } => {
                let link = link_of(conn);
                scope.mark_secure(link.is_secure());
                match event {
                    GattEvent::Read(read) => {
                        let allowed = link.is_secure()
                            && characteristic_of(server, read.handle())
                                == Some(Characteristic::Status);
                        let reply = if allowed {
                            read.accept()
                        } else {
                            read.reject(AttErrorCode::INSUFFICIENT_AUTHENTICATION)
                        };
                        if let Ok(reply) = reply {
                            reply.send().await;
                        }
                    }
                    GattEvent::Write(write) => {
                        let result = match written_value(server, &write) {
                            Some((characteristic, value)) => {
                                handle_write(shared, characteristic, link, &value).await
                            }
                            None => Err(esp32c6_embassy_demo::contract::ATT_WRITE_NOT_PERMITTED),
                        };
                        let reply = match result {
                            Ok(()) => write.accept(),
                            Err(code) => write.reject(AttErrorCode::new(code)),
                        };
                        if let Ok(reply) = reply {
                            reply.send().await;
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    // `scope` drops here (or when this future is cancelled) and raises the clean-up flag.
}

/// Print the passkey on the serial console only. It is not routed through the `log` facade, so no log
/// sink can forward it (REQ-SEC-001).
fn announce_passkey(passkey: u32) {
    esp_println::println!(
        "BLE pairing passkey: {passkey:06} (valid for this pairing attempt only)"
    );
}

#[embassy_executor::task]
pub async fn ble_task(shared: &'static Shared, controller: BleController) {
    let address = Address::random([0xff, 0x8f, 0x1a, 0x05, 0xe4, 0xff]);
    // trouble-host 0.7: HostResources<Controller, PacketPool, CONNS, CHANNELS> (the compiler's report).
    let mut resources: HostResources<
        BleController,
        DefaultPacketPool,
        CONNECTIONS_MAX,
        L2CAP_CHANNELS_MAX,
    > = HostResources::new();
    // `set_io_capabilities` takes the builder by value and returns it, so it is chained: as a separate
    // statement its result (the builder WITH DisplayOnly) would have been dropped and pairing would have
    // run without the passkey requirement (REQ-SEC-004). The third firmware build caught it as E0382.
    let stack = trouble_host::new(controller, &mut resources)
        .set_random_address(address)
        .set_io_capabilities(IoCapabilities::DisplayOnly);
    // trouble-host 0.7: `build()` gives back the stack; the peripheral and the runner are taken from it
    // through methods (the compiler's report on the second firmware build).
    let built = stack.build();
    let mut peripheral = built.peripheral();
    let runner = built.runner();
    let Ok(server) = Server::new_with_config(GapConfig::Peripheral(PeripheralConfig {
        name: ADVERTISED_NAME,
        appearance: &appearance::power_device::GENERIC_POWER_DEVICE,
    })) else {
        log::error!("The GATT server could not be created");
        return;
    };
    let host = async {
        // The host runner must be polled for anything to work.
        let mut runner = runner;
        let _ = runner.run().await;
    };
    let app = async {
        loop {
            shared.beat(Task::Ble);
            if !shared.advertise.load(Ordering::Acquire) {
                Timer::after(Duration::from_millis(250)).await;
                continue;
            }
            // The payloads are built by the host-tested library, not by the stack's AD types.
            let (advertising, adv_len) = encode_advertisement(&SERVICE_UUID_LE);
            let Some((scan_response, scan_len)) = encode_scan_response(ADVERTISED_NAME) else {
                log::error!("The advertised name does not fit a scan response");
                return;
            };
            let advertiser = peripheral
                .advertise(
                    &Default::default(),
                    Advertisement::ConnectableScannableUndirected {
                        adv_data: &advertising[..adv_len],
                        scan_data: &scan_response[..scan_len],
                    },
                )
                .await;
            let Ok(advertiser) = advertiser else {
                Timer::after(Duration::from_millis(500)).await;
                continue;
            };
            // Stop advertising as soon as the control task says so (a commit, a lock-out).
            let accepted = select(advertiser.accept(), async {
                while shared.advertise.load(Ordering::Acquire) {
                    shared.beat(Task::Ble);
                    Timer::after(Duration::from_millis(250)).await;
                }
            })
            .await;
            if let Either::First(Ok(connection)) = accepted {
                if let Ok(conn) = connection.with_attribute_server(&server) {
                    serve(&server, &conn, shared).await;
                }
            }
        }
    };
    embassy_futures::join::join(host, app).await;
}

/// The service UUID `4fafc201-1fb5-459e-8fcc-c5c9c331914b` in the little-endian byte order the
/// advertisement carries (`gatt::parse_uuid128_le` makes it from the contract string, and the
/// validator checks both agree).
const SERVICE_UUID_LE: [u8; 16] = [
    0x4b, 0x91, 0x31, 0xc3, 0xc9, 0xc5, 0xcc, 0x8f, 0x9e, 0x45, 0xb5, 0x1f, 0x01, 0xc2, 0xaf, 0x4f,
];
