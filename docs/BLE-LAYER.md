# BLE layer: decision, adapters and cut-over

Written 2026-12-11. Request: replace the BLE layer if that is what it takes to lift the `esp32-nimble` constraint.

## Decision

1. **The BLE layer is now replaceable at the cost of one file.** Every rule about a BLE write - link security,
   which characteristics are writable, the write-once lifecycle, validation, which ATT error goes back - moved out
   of the adapter into [`src/gatt.rs`](../src/gatt.rs), which is plain Rust with unit tests. An adapter only registers
   `Characteristic::ALL` and forwards each write to `handle_write`.
2. **A second adapter was written** on ESP-IDF's own NimBLE host through the raw `esp-idf-sys` bindings
   ([`src/ble_idf.rs`](../src/ble_idf.rs), Cargo feature `ble-idf`). It needs no BLE crate, so it is not tied to the
   `esp-idf-svc` line that `esp32-nimble` requires.
3. **The default stays on `esp32-nimble`** ([`src/ble_wrapper.rs`](../src/ble_wrapper.rs)). The raw adapter has never
   been compiled or run, it sits on the attacker-reachable side of the device, and the sandbox that produced this
   package has no Rust toolchain. Swapping a community-used binding for unverified `unsafe` FFI *before* it has
   compiled once and passed the hardware tests would trade a known dependency pin for an unknown memory-safety and
   availability risk (STPA hazard UCA-5.5, see [STPA-ANALYSIS.md](STPA-ANALYSIS.md#the-ble-layer-decision-seen-as-a-control-problem)).
4. **CI builds both** (`firmware` job matrix). The raw adapter's job is advisory and its output is never uploaded, so
   the first workflow run tells you whether it compiles.
5. **Cutting over is a gated procedure** (below), done as two separate changes: first the BLE adapter, then the
   `esp-idf-svc` bump.

## Evidence on the options (checked 2026-12-11)

| Option | What the sources say | Verdict |
|--------|----------------------|---------|
| Stay on `esp32-nimble` 0.13.0 | Latest release (18 Sep 2026); declares `esp-idf-svc ^0.53.0`; README shows the security calls this project uses (`set_auth`, `set_passkey`, `set_io_cap`); `OnWriteArgs` has `recv_data()`, `desc()`, `reject()` and `reject_with_error_code(u8)`. Its GitHub `main` shows a recent "Update esp-idf version" commit; whether `main` accepts `esp-idf-svc` 0.54 was **not checked**. | Default. Blocks `esp-idf-svc` 0.54 only because of its dependency declaration. |
| `nimble-rs` (`sysgrok/nimble-rs`) | The crate documentation calls it a *work in progress*, **async**, with the NimBLE C host compiled by its own `nimble-rs-sys` and an OS layer and HCI bridge written in Rust over a `bt-hci` controller. | **Not a drop-in replacement.** This corrects an earlier statement in this repository's BUILD-AND-TEST document that described it as a newer wrapper of the same kind. It would replace the host stack, not just the Rust binding. |
| Raw ESP-IDF NimBLE host via `esp-idf-sys` | The bindings contain the host API (the `esp32-nimble` documentation shows `esp_idf_sys::ble_hs_cfg` with the Security Manager fields). ESP-IDF's `bleprph` example gives the call sequence. | **Written as the opt-in adapter.** Needs verification (below). |
| ESP-IDF `protocomm` / `network_provisioning` over BLE | Espressif's own provisioning framework, with security 2 (SRP6a + AES-GCM). A heap-overflow advisory (GHSA-9r76-858f-v6jh) affected its security 2 over the NimBLE transport in v6.0 and v5.5.4 and earlier; fixed in v6.0.1, so the pinned v6.0.3 is not affected. It needs a managed component and FFI, and has no write-once or lock-out semantics. | Not chosen. Worth re-evaluating if a vendor-supported client app matters more than the write-once model. |
| `esp-idf-svc` `bt` module (Bluedroid) | Not evaluated in depth: it is a different host stack (Bluedroid), and whether its wrapper exposes the Security Manager settings needed here was not found. | Not chosen. |

## Architecture

```mermaid
flowchart LR
    subgraph LIB["Library crate (host-tested)"]
        GATT["gatt.rs<br/>Characteristic, LinkSecurity,<br/>handle_write, AttError"]
        CFG["config.rs<br/>Provisioning state machine"]
        GRD["guard.rs<br/>PairingGuard"]
        GATT --> CFG
    end
    subgraph BIN["Firmware binary (ESP-IDF only)"]
        CTX["ble_common.rs<br/>BleContext, BleTransport"]
        WRAP["ble_wrapper.rs<br/>esp32-nimble (default)"]
        IDF["ble_idf.rs<br/>raw NimBLE (feature ble-idf)"]
        FW["firmware.rs<br/>main loop"]
        ST["storage.rs<br/>NVS"]
    end
    WRAP --> CTX
    IDF --> CTX
    CTX --> GATT
    CTX --> GRD
    CTX --> ST
    FW --> CTX
```

The profile now registers **ten** characteristics (0.6.0 added the enterprise identity, chain, key and key passphrase); the raw adapter
reads their UUIDs from the profile and the default adapter lists them in `ble_wrapper.rs` (the validator checks both against the contract).

`BleTransport` is the only interface `firmware.rs` uses: `set_status`, `advertising(on)`, `rotate_passkey`,
`disconnect_all`. Adding a third adapter means implementing it and registering the same `Characteristic::ALL`.

## What differs between the adapters

| | `ble_wrapper.rs` (default) | `ble_idf.rs` (opt-in) |
|--|----------------------------|-----------------------|
| BLE binding | `esp32-nimble` 0.13 | raw `esp-idf-sys` (no extra crate) |
| `unsafe` | none | confined to this file, one `SAFETY:` comment per block (CI checks) |
| Passkey | new at boot and after a lock-out | new for every pairing attempt |
| Link security given to the profile | `encrypted()` and `authenticated()` from the connection descriptor; key size taken as 16 because legacy pairing is disabled and Secure Connections gives a 128-bit key | read from the connection descriptor (`ble_gap_conn_find`) |
| Attribute permissions | `WRITE_ENC`, `WRITE_AUTHEN` (and read equivalents) | the same flags plus `min_key_size = 16` |
| Advertising payload | name and 128-bit UUID in one payload, as the original (32 bytes needed, 31 available; **unverified**, HAT-18) | UUID in the advertisement, name in the scan response |
| Terminate a connection after a commit | not available (writes are refused anyway) | `ble_gap_terminate` |
| Status notification | `set_value` and `notify` | `ble_gatts_chr_updated` |
| Compiled and run by the author | no | no |

## Identifiers to check first when a build fails

These are the calls that could not be checked against the pinned versions. A compile error on one of them is
expected to be a rename, not a design problem; the rules live in `gatt.rs` and do not change.

**`ble_wrapper.rs`** (`esp32-nimble` 0.13): `BLEConnDesc::encrypted()` and `::authenticated()`;
`AuthReq::Mitm` and `AuthReq::Sc`; `BLEAdvertising::stop()`; `Security::set_passkey` called after start-up.
(Verified in the crate documentation: `OnWriteArgs::desc()`, `recv_data()` and `reject_with_error_code(u8)`.)

**`ble_idf.rs`** (`esp-idf-sys` 0.38 bindings of ESP-IDF 6.0.3):

| Area | Identifiers |
|------|-------------|
| Host start | `nimble_port_init`, `nimble_port_run`, `nimble_port_freertos_init`, `nimble_port_freertos_deinit`, `ble_store_config_init`, `ble_svc_gap_init`, `ble_svc_gatt_init`, `ble_svc_gap_device_name_set` |
| Configuration | `ble_hs_cfg` fields `sync_cb`, `reset_cb`, `sm_io_cap`, and the bit-field setters `set_sm_bonding`, `set_sm_mitm`, `set_sm_sc` |
| GATT table | `ble_gatt_svc_def` (`type_`, `uuid`, `characteristics`), `ble_gatt_chr_def` (`uuid`, `access_cb`, `arg`, `flags`, `min_key_size`, `val_handle`), `ble_uuid128_t` (`u.type_`, `value`), constants `BLE_UUID_TYPE_128`, `BLE_GATT_SVC_TYPE_PRIMARY`, `BLE_GATT_CHR_F_*`, `ble_gatts_count_cfg`, `ble_gatts_add_svcs`, `ble_gatts_chr_updated` |
| Access callback | `ble_gatt_access_ctxt` (`op`, `om`), `BLE_GATT_ACCESS_OP_WRITE_CHR`, `BLE_GATT_ACCESS_OP_READ_CHR`, `ble_hs_mbuf_to_flat`, `os_mbuf_append` |
| GAP events | `ble_gap_event` and its union members `connect`, `enc_change`, `passkey` (reached as `__bindgen_anon_1`), `BLE_GAP_EVENT_*`, `BLE_SM_IOACT_DISP`, `ble_sm_io` (`action`, `passkey`), `ble_sm_inject_io` |
| Connection | `ble_gap_conn_desc.sec_state` with `encrypted()`, `authenticated()`, `key_size()`; `ble_gap_conn_find`, `ble_gap_terminate` |
| Advertising | `ble_hs_adv_fields` (`flags`, `uuids128`, `num_uuids128`, `name`, `name_len`, setters `set_uuids128_is_complete` and `set_name_is_complete`), `BLE_HS_ADV_F_DISC_GEN`, `BLE_HS_ADV_F_BREDR_UNSUP`, `ble_gap_adv_params`, `BLE_GAP_CONN_MODE_UND`, `BLE_GAP_DISC_MODE_GEN`, `BLE_HS_FOREVER`, `ble_gap_adv_set_fields`, `ble_gap_adv_rsp_set_fields`, `ble_gap_adv_start`, `ble_gap_adv_stop`, `ble_gap_adv_active`, `ble_hs_util_ensure_addr`, `ble_hs_id_infer_auto` |
| Thread safety | `BleContext` is placed in a `static OnceLock`, which needs it to be `Send` and `Sync`; that depends on `EspNvsPartition` being both (the default adapter's callbacks need the same) |

`src/platform.rs` has the same kind of uncertainty for the GPIO and restart calls (`gpio_reset_pin`,
`gpio_set_direction`, `gpio_set_pull_mode`, `gpio_set_level`, `gpio_get_level`, the `gpio_mode_t_*` and
`gpio_pull_mode_t_*` constants, `esp_restart`, `nvs_flash_deinit`, `nvs_flash_erase`, `esp_random`). They are
used instead of `esp-idf-hal`'s `PinDriver` because the current `PinDriver::input` documentation shows an extra
`Pull` argument that the 0.4.0 call did not have, so the safe wrapper's signature depends on the release.

## Cut-over procedure

Do the steps in order and stop at the first gate that fails. **Gate means evidence, not opinion.**

| Step | Action | Gate |
|------|--------|------|
| 1 | Push the 0.5.0 package; let CI run | `contracts`, `host-tests` and the `esp32-nimble` firmware job are green; the `idf` job's result is read (compile errors there are expected to be renames from the table above) |
| 2 | Fix the `ble-idf` build until the `idf` job compiles | G1: the `idf` job is green with `--features ble-idf` |
| 3 | Review every `unsafe` block of `ble_idf.rs` with a second person | G2: written sign-off (the validator already guarantees a `SAFETY:` comment per block, not that the comment is true) |
| 4 | Flash a `ble-idf` build and run HAT-1 to HAT-3, HAT-10 to HAT-12 and HAT-13 to HAT-18 (that set is HAT-19) | G3: all pass; differences from the default adapter are recorded |
| 5 | Make the raw adapter the default: delete `ble_wrapper.rs`, remove the `cfg` on `mod ble_idf`, delete the `ble-idf` feature, remove `esp32-nimble` from `Cargo.toml` and the `idf` matrix entry from the workflow | G4: host tests and the firmware job are green; HAT-19 repeated on the CI artifact |
| 6 | Only now bump the platform, as a **separate change**, on a machine with network access: `cargo update -p esp-idf-svc --precise 0.54.2` (this also moves `esp-idf-sys` and `esp-idf-hal`), set `ESP_IDF_VERSION` to the newest ESP-IDF that `esp-idf-sys` 0.39 documents, update the version table in BUILD-AND-TEST, remove the Dependabot ignore entries, run `cargo audit` | G5: CI green; HAT-9 (all of HAT-1 to HAT-5 and HAT-10 to HAT-19) repeated |
| Rollback | Revert step 6, then step 5; the tag of 0.5.0 builds the `esp32-nimble` adapter | - |

Why two separate changes: an ESP-IDF or crate bump moves the Wi-Fi, TLS and BLE controller layers at once. If the BLE
adapter and the platform change together, a regression cannot be attributed to either.

Why `esp32-nimble` cannot just stay as an unused optional dependency: Cargo resolves every optional dependency into
the lock file, and two `esp-idf-sys` versions cannot coexist (the crate declares a `links` key), so the 0.54 line
cannot resolve while `esp32-nimble` is in the manifest at all. This package's validator fails on a lock file that
holds two `esp-idf-*` versions.

## Sources (read 2026-12-11)

- `esp32-nimble` dependencies and versions: <https://docs.rs/esp32-nimble>, <https://lib.rs/crates/esp32-nimble>; `OnWriteArgs`: <https://taks.github.io/esp32-nimble/esp32_nimble/struct.OnWriteArgs.html>; `esp_idf_sys::ble_hs_cfg`: <https://taks.github.io/esp32-nimble/esp_idf_sys/struct.ble_hs_cfg.html>
- `nimble-rs`: <https://github.com/sysgrok/nimble-rs>, <https://docs.rs/nimble-rs>
- ESP-IDF NimBLE host: <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/bluetooth/nimble/index.html>; `bleprph` example: <https://github.com/espressif/esp-idf/blob/master/examples/bluetooth/nimble/bleprph/main/main.c>
- NimBLE GAP reference: <https://mynewt.apache.org/latest/network/ble_hs/ble_gap.html>; return codes: <https://mynewt.apache.org/latest/network/ble_hs/ble_hs_return_codes.html>
- ESP-IDF SMP (bonding is optional, nothing is stored if neither side bonds): <https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-guides/ble/smp.html>
- Protocomm and the Security 2 advisory: <https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-reference/provisioning/protocomm.html>, <https://github.com/espressif/esp-idf/security/advisories/GHSA-9r76-858f-v6jh>
- `esp-idf-hal` `PinDriver`: <https://esp-rs.github.io/esp-idf/esp_idf_hal/gpio/struct.PinDriver.html>
