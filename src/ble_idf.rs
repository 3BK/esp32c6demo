//! BLE adapter on ESP-IDF's own NimBLE host, through the raw `esp-idf-sys` bindings (opt-in
//! feature `ble-idf`). It needs no BLE crate at all, so it is not tied to the `esp-idf-svc` line
//! that `esp32-nimble` requires; see `docs/BLE-LAYER.md` for why it is not the default yet.
//!
//! All rules (access, validation, ATT errors, lifecycle) are in `esp32c6_freertos_demo::gatt`.
//! This file only registers the GATT table, handles GAP events and calls into the C host. It is
//! one of the two files allowed to contain `unsafe`; every block has a `SAFETY:` comment. The call
//! sequence follows ESP-IDF's `bluetooth/nimble/bleprph` example. **None of this has been compiled
//! or run by its author**; the identifiers most likely to need adjusting are listed in
//! `docs/BLE-LAYER.md`.
#![allow(unsafe_code)]

use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use std::ffi::CString;
use std::sync::{Mutex, OnceLock, PoisonError};

use anyhow::{Result, anyhow};
use esp_idf_svc::sys;

use esp32c6_freertos_demo::contract::{
    ADVERTISED_NAME, ATT_INVALID_VALUE_LENGTH, ATT_UNLIKELY_ERROR, MAX_WRITE_BYTES,
    MIN_LINK_KEY_BYTES, PROV_SERVICE_UUID,
};
use esp32c6_freertos_demo::gatt::{Characteristic, LinkSecurity, parse_uuid128_le};

use crate::ble_common::{BleContext, BleTransport, announce_passkey};
use crate::platform;

/// `BLE_HS_CONN_HANDLE_NONE`.
const NO_CONNECTION: u16 = 0xFFFF;
/// HCI reason "Remote User Terminated Connection".
const REASON_REMOTE_USER_TERMINATED: u8 = 0x13;
/// `BLE_HS_IO_DISPLAY_ONLY` in the Security Manager IO capability encoding.
const IO_CAP_DISPLAY_ONLY: u8 = 0;

static CTX: OnceLock<BleContext> = OnceLock::new();
static SERVICE_UUID: OnceLock<&'static sys::ble_uuid128_t> = OnceLock::new();
static SYNCED: AtomicBool = AtomicBool::new(false);
static OWN_ADDR_TYPE: AtomicU8 = AtomicU8::new(0);
static CONN_HANDLE: AtomicU16 = AtomicU16::new(NO_CONNECTION);
static SECURE_SEEN: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicU16 = AtomicU16::new(0);
static STATUS_TEXT: Mutex<String> = Mutex::new(String::new());
static ADV_NAME: &[u8] = ADVERTISED_NAME.as_bytes();

fn check_rc(rc: c_int, what: &str) -> Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(anyhow!("{what} failed (NimBLE return code {rc})"))
    }
}

// --- GATT table -------------------------------------------------------------------------------

fn leak_uuid(text: &str) -> Result<&'static sys::ble_uuid128_t> {
    let bytes = parse_uuid128_le(text).ok_or_else(|| anyhow!("invalid UUID {text}"))?;
    // SAFETY: `ble_uuid128_t` is a plain C struct of integers; the all-zero value is valid.
    let mut uuid: sys::ble_uuid128_t = unsafe { core::mem::zeroed() };
    uuid.u.type_ = sys::BLE_UUID_TYPE_128 as u8;
    uuid.value = bytes;
    Ok(Box::leak(Box::new(uuid)))
}

fn flags_for(characteristic: Characteristic) -> sys::ble_gatt_chr_flags {
    let flags = if characteristic.is_writable() {
        sys::BLE_GATT_CHR_F_WRITE | sys::BLE_GATT_CHR_F_WRITE_ENC | sys::BLE_GATT_CHR_F_WRITE_AUTHEN
    } else {
        sys::BLE_GATT_CHR_F_READ
            | sys::BLE_GATT_CHR_F_READ_ENC
            | sys::BLE_GATT_CHR_F_READ_AUTHEN
            | sys::BLE_GATT_CHR_F_NOTIFY
    };
    flags as sys::ble_gatt_chr_flags
}

/// Build the service table once and leak it: NimBLE keeps pointers into it for the life of the host.
fn build_service_table() -> Result<&'static [sys::ble_gatt_svc_def; 2]> {
    let service_uuid = leak_uuid(PROV_SERVICE_UUID)?;
    SERVICE_UUID
        .set(service_uuid)
        .map_err(|_| anyhow!("service table built twice"))?;

    let mut characteristics: Vec<sys::ble_gatt_chr_def> =
        Vec::with_capacity(Characteristic::ALL.len() + 1);
    for (index, characteristic) in Characteristic::ALL.iter().copied().enumerate() {
        let uuid = leak_uuid(characteristic.uuid())?;
        // SAFETY: plain C struct of integers, pointers and optional function pointers; the
        // all-zero value (null pointers, `None`) is valid.
        let mut def: sys::ble_gatt_chr_def = unsafe { core::mem::zeroed() };
        def.uuid = core::ptr::from_ref(&uuid.u);
        def.access_cb = Some(access_cb);
        // The index into `Characteristic::ALL` travels in the pointer-sized `arg` field.
        def.arg = index as *mut c_void;
        def.flags = flags_for(characteristic);
        def.min_key_size = MIN_LINK_KEY_BYTES;
        if characteristic == Characteristic::Status {
            def.val_handle = STATUS_HANDLE.as_ptr();
        }
        characteristics.push(def);
    }
    // SAFETY: as above; the zeroed entry is the list terminator NimBLE expects.
    characteristics.push(unsafe { core::mem::zeroed() });
    let characteristics: &'static [sys::ble_gatt_chr_def] =
        Box::leak(characteristics.into_boxed_slice());

    // SAFETY: as above.
    let mut service: sys::ble_gatt_svc_def = unsafe { core::mem::zeroed() };
    service.type_ = sys::BLE_GATT_SVC_TYPE_PRIMARY as u8;
    service.uuid = core::ptr::from_ref(&service_uuid.u);
    service.characteristics = characteristics.as_ptr();
    // SAFETY: as above; the second zeroed entry terminates the service list.
    let terminator: sys::ble_gatt_svc_def = unsafe { core::mem::zeroed() };
    Ok(Box::leak(Box::new([service, terminator])))
}

/// Security properties of the connection `conn_handle`, or `LinkSecurity::NONE` if it is unknown.
fn link_security(conn_handle: u16) -> LinkSecurity {
    // SAFETY: plain C struct of integers; the all-zero value is valid and is overwritten below.
    let mut desc: sys::ble_gap_conn_desc = unsafe { core::mem::zeroed() };
    // SAFETY: `desc` is a valid, exclusive out-pointer for the duration of the call.
    let rc = unsafe { sys::ble_gap_conn_find(conn_handle, &mut desc) };
    if rc != 0 {
        return LinkSecurity::NONE;
    }
    LinkSecurity {
        encrypted: desc.sec_state.encrypted() != 0,
        authenticated: desc.sec_state.authenticated() != 0,
        key_size: u8::try_from(desc.sec_state.key_size()).unwrap_or(0),
    }
}

/// GATT access callback: one invocation per read or write of a characteristic.
unsafe extern "C" fn access_cb(
    conn_handle: u16,
    _attr_handle: u16,
    ctxt: *mut sys::ble_gatt_access_ctxt,
    arg: *mut c_void,
) -> c_int {
    let unlikely = c_int::from(ATT_UNLIKELY_ERROR);
    // SAFETY: NimBLE passes a valid, exclusive pointer that lives for the duration of the callback.
    let Some(ctxt) = (unsafe { ctxt.as_mut() }) else {
        return unlikely;
    };
    let Some(characteristic) = Characteristic::ALL.get(arg as usize).copied() else {
        return unlikely;
    };
    let Some(ctx) = CTX.get() else {
        return unlikely;
    };
    let op = u32::from(ctxt.op);
    if op == sys::BLE_GATT_ACCESS_OP_WRITE_CHR {
        let mut buffer = [0u8; MAX_WRITE_BYTES + 1];
        let mut length: u16 = 0;
        // SAFETY: `ctxt.om` is the valid mbuf chain NimBLE supplies for a write; `buffer` and
        // `length` are valid for the lengths passed. The call copies at most `buffer.len()` bytes
        // and fails with an error code if the value is longer.
        let rc = unsafe {
            sys::ble_hs_mbuf_to_flat(
                ctxt.om,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer.len() as u16,
                &mut length,
            )
        };
        if rc != 0 {
            return c_int::from(ATT_INVALID_VALUE_LENGTH);
        }
        let data = &buffer[..usize::from(length).min(buffer.len())];
        match ctx.write(characteristic, link_security(conn_handle), data) {
            Ok(()) => 0,
            Err(code) => c_int::from(code),
        }
    } else if op == sys::BLE_GATT_ACCESS_OP_READ_CHR && characteristic.is_readable() {
        let text = STATUS_TEXT
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        // SAFETY: `ctxt.om` is the valid response mbuf for a read; the pointer and length describe
        // `text`, which outlives the call (NimBLE copies the bytes).
        let rc = unsafe {
            sys::os_mbuf_append(ctxt.om, text.as_ptr().cast::<c_void>(), text.len() as u16)
        };
        if rc == 0 { 0 } else { unlikely }
    } else {
        unlikely
    }
}

// --- GAP events -----------------------------------------------------------------------------------

/// GAP event callback: connection life cycle, pairing and passkey display.
unsafe extern "C" fn gap_event(event: *mut sys::ble_gap_event, _arg: *mut c_void) -> c_int {
    // SAFETY: NimBLE passes a valid pointer that lives for the duration of the callback.
    let Some(event) = (unsafe { event.as_ref() }) else {
        return 0;
    };
    let Some(ctx) = CTX.get() else {
        return 0;
    };
    let kind = u32::from(event.type_);
    if kind == sys::BLE_GAP_EVENT_CONNECT {
        // SAFETY: for this event type the `connect` member of the event union is the active one.
        let connect = unsafe { &event.__bindgen_anon_1.connect };
        if connect.status == 0 {
            CONN_HANDLE.store(connect.conn_handle, Ordering::Release);
            SECURE_SEEN.store(false, Ordering::Release);
            ctx.connected();
        } else {
            log::warn!("BLE connection attempt failed (status {})", connect.status);
        }
    } else if kind == sys::BLE_GAP_EVENT_DISCONNECT {
        CONN_HANDLE.store(NO_CONNECTION, Ordering::Release);
        ctx.disconnected(SECURE_SEEN.swap(false, Ordering::AcqRel));
    } else if kind == sys::BLE_GAP_EVENT_ENC_CHANGE {
        // SAFETY: for this event type the `enc_change` member of the event union is the active one.
        let change = unsafe { &event.__bindgen_anon_1.enc_change };
        let secure = change.status == 0 && link_security(change.conn_handle).is_secure();
        SECURE_SEEN.store(secure, Ordering::Release);
        log::info!(
            "BLE link encryption changed (status {}, secure: {secure})",
            change.status
        );
    } else if kind == sys::BLE_GAP_EVENT_PASSKEY_ACTION {
        // SAFETY: for this event type the `passkey` member of the event union is the active one.
        let request = unsafe { &event.__bindgen_anon_1.passkey };
        if u32::from(request.params.action) == sys::BLE_SM_IOACT_DISP {
            // A fresh passkey for every pairing attempt, shown on the serial console only.
            let passkey = platform::random_passkey();
            announce_passkey(passkey, "valid for this pairing attempt only");
            // SAFETY: plain C struct; the all-zero value is valid and the fields used are set below.
            let mut response: sys::ble_sm_io = unsafe { core::mem::zeroed() };
            response.action = sys::BLE_SM_IOACT_DISP as u8;
            response.__bindgen_anon_1.passkey = passkey;
            // SAFETY: `response` is a valid, exclusive pointer for the duration of the call.
            let rc = unsafe { sys::ble_sm_inject_io(request.conn_handle, &mut response) };
            if rc != 0 {
                log::warn!("Injecting the passkey failed (NimBLE return code {rc})");
            }
        }
    }
    0
}

unsafe extern "C" fn on_sync() {
    let mut address_type: u8 = 0;
    // SAFETY: both functions are valid once the host has synchronised; `address_type` is a valid
    // out-pointer for the second call.
    let rc = unsafe {
        let ensure = sys::ble_hs_util_ensure_addr(0);
        if ensure == 0 {
            sys::ble_hs_id_infer_auto(0, &mut address_type)
        } else {
            ensure
        }
    };
    if rc == 0 {
        OWN_ADDR_TYPE.store(address_type, Ordering::Release);
        SYNCED.store(true, Ordering::Release);
        log::info!("BLE host synchronised");
    } else {
        log::error!("BLE address set-up failed (NimBLE return code {rc})");
    }
}

unsafe extern "C" fn on_reset(reason: c_int) {
    SYNCED.store(false, Ordering::Release);
    log::warn!("BLE host reset (reason {reason})");
}

unsafe extern "C" fn host_task(_arg: *mut c_void) {
    // SAFETY: called once, as the body of the host task created by `nimble_port_freertos_init`.
    unsafe {
        sys::nimble_port_run();
        sys::nimble_port_freertos_deinit();
    }
}

/// REQ-SEC-004, REQ-SEC-012: Secure Connections, MITM protection, display-only IO capability and
/// no bonding. Must run before the host task starts.
fn configure_host() {
    // SAFETY: `ble_hs_cfg` is the host's global configuration. It is written here, before the host
    // task exists, so nothing else accesses it concurrently; the reference does not escape.
    let cfg = unsafe { &mut *core::ptr::addr_of_mut!(sys::ble_hs_cfg) };
    cfg.sync_cb = Some(on_sync);
    cfg.reset_cb = Some(on_reset);
    cfg.sm_io_cap = IO_CAP_DISPLAY_ONLY;
    cfg.set_sm_bonding(0);
    cfg.set_sm_mitm(1);
    cfg.set_sm_sc(1);
}

fn start_advertising() -> Result<()> {
    let service_uuid = SERVICE_UUID
        .get()
        .copied()
        .ok_or_else(|| anyhow!("service UUID not initialised"))?;

    // The 128-bit UUID goes into the advertisement and the name into the scan response, because
    // both together do not fit the 31 bytes of one legacy advertising payload.
    // SAFETY: plain C struct; the all-zero value means "no field present".
    let mut fields: sys::ble_hs_adv_fields = unsafe { core::mem::zeroed() };
    fields.flags = (sys::BLE_HS_ADV_F_DISC_GEN | sys::BLE_HS_ADV_F_BREDR_UNSUP) as u8;
    fields.uuids128 = core::ptr::from_ref(service_uuid);
    fields.num_uuids128 = 1;
    fields.set_uuids128_is_complete(1);
    // SAFETY: `fields` is valid for the call; NimBLE copies the data and the UUID is 'static.
    let rc = unsafe { sys::ble_gap_adv_set_fields(&fields) };
    check_rc(rc, "ble_gap_adv_set_fields")?;

    // SAFETY: plain C struct; the all-zero value means "no field present".
    let mut response: sys::ble_hs_adv_fields = unsafe { core::mem::zeroed() };
    response.name = ADV_NAME.as_ptr();
    response.name_len = u8::try_from(ADV_NAME.len()).unwrap_or(0);
    response.set_name_is_complete(1);
    // SAFETY: `response` is valid for the call; NimBLE copies the data and the name is 'static.
    let rc = unsafe { sys::ble_gap_adv_rsp_set_fields(&response) };
    check_rc(rc, "ble_gap_adv_rsp_set_fields")?;

    // SAFETY: plain C struct; the all-zero value selects defaults, the two fields set are enums.
    let mut params: sys::ble_gap_adv_params = unsafe { core::mem::zeroed() };
    params.conn_mode = sys::BLE_GAP_CONN_MODE_UND as u8;
    params.disc_mode = sys::BLE_GAP_DISC_MODE_GEN as u8;
    // SAFETY: `params` is valid for the call; the callback is a `'static` function and no
    // argument pointer is passed.
    let rc = unsafe {
        sys::ble_gap_adv_start(
            OWN_ADDR_TYPE.load(Ordering::Acquire),
            core::ptr::null(),
            sys::BLE_HS_FOREVER as i32,
            &params,
            Some(gap_event),
            core::ptr::null_mut(),
        )
    };
    check_rc(rc, "ble_gap_adv_start")
}

// --- Adapter --------------------------------------------------------------------------------------

pub struct IdfBle;

impl IdfBle {
    /// Initialise the NimBLE host, register the service and start the host task. Advertising is
    /// started later by the main loop, only while the device is unprovisioned and the pairing guard
    /// allows it.
    pub fn start(ctx: &BleContext, initial_status: &str) -> Result<Self> {
        CTX.set(ctx.clone())
            .map_err(|_| anyhow!("BLE adapter started twice"))?;
        *STATUS_TEXT.lock().unwrap_or_else(PoisonError::into_inner) = initial_status.to_string();
        let table = build_service_table()?;
        let name = CString::new(ADVERTISED_NAME)?;

        // SAFETY: `nimble_port_init` has no preconditions beyond an initialised NVS, which the
        // caller guarantees.
        sys::esp!(unsafe { sys::nimble_port_init() })?;
        configure_host();
        // SAFETY: called after `nimble_port_init` and before the host task starts, as in ESP-IDF's
        // `bleprph` example. `table` is `'static` and terminated by a zeroed entry; `name` is a
        // valid C string that NimBLE copies.
        unsafe {
            sys::ble_svc_gap_init();
            sys::ble_svc_gatt_init();
            check_rc(
                sys::ble_gatts_count_cfg(table.as_ptr()),
                "ble_gatts_count_cfg",
            )?;
            check_rc(
                sys::ble_gatts_add_svcs(table.as_ptr()),
                "ble_gatts_add_svcs",
            )?;
            check_rc(
                sys::ble_svc_gap_device_name_set(name.as_ptr()),
                "ble_svc_gap_device_name_set",
            )?;
            sys::ble_store_config_init();
            sys::nimble_port_freertos_init(Some(host_task));
        }
        log::info!(
            "BLE service registered (raw NimBLE adapter); advertising is controlled by the main loop"
        );
        Ok(Self)
    }
}

impl BleTransport for IdfBle {
    fn set_status(&mut self, text: &str) {
        {
            let mut current = STATUS_TEXT.lock().unwrap_or_else(PoisonError::into_inner);
            if *current == text {
                return;
            }
            *current = text.to_string();
        }
        let handle = STATUS_HANDLE.load(Ordering::Acquire);
        if handle != 0 {
            // SAFETY: `handle` is the value handle NimBLE assigned when the service was registered.
            unsafe { sys::ble_gatts_chr_updated(handle) };
        }
        log::info!("BLE status updated: {text}");
    }

    fn advertising(&mut self, on: bool) {
        if !SYNCED.load(Ordering::Acquire) {
            return;
        }
        // SAFETY: no arguments, no side effects.
        let active = unsafe { sys::ble_gap_adv_active() } != 0;
        if on && !active {
            match start_advertising() {
                Ok(()) => log::info!("BLE advertising started as {ADVERTISED_NAME}"),
                Err(err) => log::warn!("BLE advertising could not be started: {err:?}"),
            }
        } else if !on && active {
            // SAFETY: no arguments.
            let rc = unsafe { sys::ble_gap_adv_stop() };
            log::info!("BLE advertising stopped (NimBLE return code {rc})");
        }
    }

    fn rotate_passkey(&mut self) {
        // A fresh passkey is generated for every pairing attempt (see `gap_event`), so there is
        // nothing to rotate here.
        log::info!("Pairing lock-out started; the next pairing attempt uses a fresh passkey");
    }

    fn disconnect_all(&mut self) {
        let handle = CONN_HANDLE.load(Ordering::Acquire);
        if handle != NO_CONNECTION {
            // SAFETY: `handle` was reported by the host for a live connection; a stale handle only
            // yields an error code.
            let rc = unsafe { sys::ble_gap_terminate(handle, REASON_REMOTE_USER_TERMINATED) };
            log::info!("BLE connection terminated (NimBLE return code {rc})");
        }
    }
}
