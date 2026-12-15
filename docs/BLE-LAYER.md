# BLE layer

Practice: IEEE 1016 (design description), STPA ([STPA-ANALYSIS.md](STPA-ANALYSIS.md)). The BLE layer is
[`src/fw/ble.rs`](../src/fw/ble.rs) on `trouble-host` and the `esp-radio` BLE controller. Every rule is in the
tested, transport-neutral profile [`src/gatt.rs`](../src/gatt.rs). BLE contract 5.1.0
([`contracts/ble-provisioning-contract.json`](../contracts/ble-provisioning-contract.json)); the wire format did
not change from 5.0.0 (clients need no update).

## Why one adapter

0.8.0 shipped two adapters (one on the `esp32-nimble` wrapper, one on the raw NimBLE host) and a gated cut-over
between them (REQ-BLD-005). Both sat on NimBLE inside ESP-IDF and are gone. The rules that decide what a write
does live in `gatt.rs`, so the adapter only registers the characteristics and forwards:

```text
radio -> trouble-host -> fw/ble.rs: handle -> Characteristic
      -> gatt::plan_write            (link secure? writable? device open? exact command?)
         Reject    -> ATT error
         Immediate -> gatt::handle_write_with_vault   (stage, kek-init)
         Commit    -> begin_commit, step + yield, commit_prepared, gatt::commit_outcome
```

## Security properties (and where each is enforced)

| Property | Enforced by |
|----------|-------------|
| Encrypted **and** authenticated link (LE Secure Connections, MITM, 128-bit key) on every read and write | `gatt::plan_write` / `handle_write_with_vault` for writes; `fw/ble.rs::serve` for reads. The attribute permissions of `trouble-host` are **not** relied on (UCA-2.2). |
| Passkey, DisplayOnly | `stack.set_io_capabilities(IoCapabilities::DisplayOnly)`; the passkey is printed on the serial console only (`announce_passkey`, not through the `log` facade) |
| No bonding | `Connection::set_bondable(false)` (a connection is not bondable by default); no bond storage exists in the firmware (REQ-SEC-012) |
| One connection | `CONNECTIONS_MAX = 1` (the validator checks it against the contract) |
| Advertising only while unprovisioned and not locked out | `control_task` sets a flag every 500 ms; `ble_task` obeys it (REQ-SEC-009) |
| Lock-out after repeated failed pairings | `guard::PairingGuard`, fed by `control::settle_connections` (REQ-SEC-010) |
| Staged values and an unused KEK die with the connection | `ConnectionScope::drop` raises a flag; the control task and the next connection clean up (REQ-PROV-010, REQ-RAII-005) |

## Advertising

The advertisement carries the flags and the 128-bit service UUID (21 bytes); the scan response carries the
complete local name `ESP32C6-PROV` (14 bytes). 0.8.0's default adapter put both into one 31-byte payload and
needed 32 bytes (R21); splitting them removes that problem. HAT-18 shows what scanners display.

## Writes larger than the default MTU

The contract allows writes of up to 512 bytes. The ATT default MTU is 23 (20 bytes of value). A client
negotiates a larger MTU; the key and the chain are uploaded in chunks (REQ-PROV-014). The packet-pool MTU of
`trouble-host` is a Cargo feature of that crate whose name was **not verified**; set it so that an MTU of at
least 247 can be negotiated, and have clients use chunks of at most 244 bytes. HAT-23 covers a client that
sends too much.

## Identifiers to check first when a build fails

Seen in the esp-hal `bas_peripheral` example (read 2026-12-14): `BleConnector::new(peripherals.BT,
Default::default())`, `ExternalController::<_, 1>::new(connector)`,
`HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX>`,
`trouble_host::new(controller, &mut resources).set_random_address(address)`, `stack.build()` into
`Host { peripheral, runner, .. }`, and the `#[gatt_server]`, `#[gatt_service]`, `#[characteristic]` macros.

From the trouble documentation: `GattConnectionEvent::{Disconnected, Gatt, PairingComplete}`,
`GattEvent::{Read, Write}`, `event.handle()`, `event.data()`, `event.accept()`, `event.reject(..)`,
`Connection::{request_security, security_level, set_bondable}`.

**UNVERIFIED** (written from memory): `stack.set_io_capabilities`, `IoCapabilities::DisplayOnly`,
`GattConnectionEvent::PassKeyDisplay` and `PassKey::value`, `AttErrorCode::new` and its constants,
`characteristic.set` and `.notify`, `Server::new_with_config`, `GapConfig`, `appearance`, the `AdStructure`
helpers, `LE_GENERAL_DISCOVERABLE`, the `heapless` value types of the characteristics, and the Cargo feature
names of `trouble-host`.

## Gates before anything is flashed to a field device

| Gate | Check |
|------|-------|
| G1 | `cargo fw --locked` compiles (first run of CI) |
| G2 | HAT-1 and HAT-2: no access without pairing; wrong passkey refused; no bond survives a reboot |
| G3 | HAT-3, HAT-11, HAT-23: invalid and oversized writes, the lock after commit, chunked uploads |
| G4 | HAT-13: lock-out after five failed attempts |
| G5 | HAT-18: what two different scanners show |
