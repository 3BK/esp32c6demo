# Operations

## First-use provisioning procedure

Prerequisites: a flashed device in the **unprovisioned** state, a serial console (USB cable to the DevKit's UART
port), and a BLE client that supports pairing with passkey entry and writing GATT characteristics (for example a
generic BLE explorer app on a phone or laptop).

1. Power the device with the console open. After boot the firmware prints a line like
   `BLE pairing passkey: 042517 (valid until the next reboot)`. The passkey is random on every boot and is never
   written to the log facade. The status characteristic reads `unprovisioned`.
2. Scan for `ESP32C6-PROV`, connect, and pair when prompted; enter the passkey. All characteristics refuse access on
   an unpaired link.
3. Write UTF-8 strings (no length prefix) to the characteristics. Nothing is stored yet; you may rewrite any of them:
   - **SSID**: up to 32 bytes.
   - **Passphrase**: 8-63 printable ASCII characters (64 hex digits only in `wpa2` mode).
   - **Mode** (optional): `wpa3` or `wpa2`. Not written means `wpa3`. Use `wpa2` only for an access point that
     cannot do WPA3-Personal.
   - **Telemetry URL**: `https://host[:port]/path`, up to 255 bytes, no `user:pass@`.
   A rejected write returns an ATT error and changes nothing. The reason is on the console, never the value.
4. Check the console shows no rejection, then write **`commit`** (exactly, lower case, no newline) to the commit
   characteristic. The device validates all four values together, stores them, and locks. A rejected commit
   (missing field, `wpa3` with a 64-digit key, flash error) changes nothing and can be corrected and retried.
5. After a successful commit BLE advertising stops. Subscribe to the status characteristic before committing if you
   want to see it: expect `connecting:<ssid>` then `connected:<ipv4>` within a few service cycles (5 s each).
6. Confirm at the collector that a 2xx POST arrives about every 5 s. Telemetry starts only after SNTP has
   synchronised the clock.

**The commit is final.** Typos found afterwards need a factory reset. Confirm every value before you commit.
A reboot never unlocks the device.

Upgrade note: devices flashed with 0.3.x or older have no commit marker, so they start unprovisioned and must be
provisioned again.

## Factory reset (the only way to change a locked device)

1. Make sure the firmware is running (console shows log lines). **Do not** hold BOOT while resetting or powering
   on: GPIO9 low at reset selects the ROM download mode instead.
2. Press and hold **BOOT** for **10 seconds**. A shorter press does nothing.
3. The console prints `Factory reset complete. Release the BOOT button now`. Release it. The device restarts as
   unprovisioned, advertises again and prints a new passkey. Configuration and BLE bonds are gone; unpair the device
   on your BLE clients as well.
4. If the console prints `Factory reset failed`, nothing was erased; try again.

Without the button: `espflash erase-parts --chip esp32c6 nvs` erases the same data over USB. A full
`espflash erase-flash` also removes the firmware.

If the status reads `fault`, the stored configuration is invalid. Nothing can be written; use the factory reset.

## Console and logging

The UART console carries the pairing passkey and the application log. Logs never contain passphrases; URLs appear
as scheme and host only; SSIDs and IPv4 addresses do appear. There is no remote log shipping (see the gap register
in the security document), so capture the console during commissioning if you need an audit trail.

## Incident response (suspected compromise or lost device)

1. Rotate the Wi-Fi passphrase on the access point and any tokens at the collector.
2. Remove or block the device at the collector; revoke any client certificate if mTLS is later added.
3. Factory-reset the device (above) and re-provision with new values. Unpair the device on BLE clients.
4. Review collector logs for unexpected sources or payloads; the device identifier is a constant, so it
   does not distinguish individual units.
5. Record the event, the firmware version (`BUILD-INFO.txt` and `SHA384SUMS` of the flashed image) and the
   corrective action in your incident register.

Anyone with physical access to the BOOT button can wipe a device, and anyone with the serial console can read the
pairing passkey after that. Treat physical access as the control that matters; see the security document.

## Release and verification of images

```bash
sha384sum -c SHA384SUMS            # in the unpacked artifact directory (CNSA 1.0 hash)
espflash write-bin --chip esp32c6 0x0 esp32c6-freertos-demo-merged-0x0.bin
```

Compare `BUILD-INFO.txt` (commit, object format, toolchain, ESP-IDF version, features) with the release record. A
release must show `features: default`.

## Hardware acceptance tests

Run once per firmware version on a representative DevKit. Record pass/fail, firmware checksum and date.

| ID | Procedure | Expected |
|----|-----------|----------|
| HAT-1 | Connect with a BLE client **without** pairing and try to read or write each characteristic. | Every access fails with an authentication or encryption ATT error. |
| HAT-2 | Pair with a wrong passkey, then with the correct one; reboot (unprovisioned device) and compare passkeys. | Wrong passkey fails; correct passkey succeeds; passkey differs after reboot. |
| HAT-3 | Stage: a 33-byte SSID, a 7-character passphrase, mode `wpa1`, `ftp://...`, `https://user:pw@host/`, 600 bytes of data, invalid UTF-8. Then watch the LED on GPIO4. | Each write is rejected with an ATT error, nothing is staged, the LED keeps blinking, no reboot. |
| HAT-4 | Stage all values, write `commit`, power-cycle during and after. (a) Remove power while the commit is being written, repeat until it happens mid-write if you can; (b) after a normal commit, power-cycle. | (a) the device boots unprovisioned (no half configuration); (b) values persist, the device reconnects, status is not `unprovisioned`. |
| HAT-5 | Point the URL at a collector with (a) a valid certificate and the CNSA policy of the contract, (b) an expired certificate, (c) a certificate for another host, (d) a policy that offers only AES-128 or CBC suites. Capture the handshake. | (a) 2xx; capture shows TLS 1.3 `TLS_AES_256_GCM_SHA384` or TLS 1.2 ECDHE AES-256-GCM-SHA384 with secp384r1 (record it); (b), (c) and (d) no telemetry delivered. |
| HAT-6 | Block NTP at the firewall, commit an HTTPS URL. | No POST until time is synchronised; POSTs start after NTP is allowed. |
| HAT-7 | Run for 24 h with the access point rebooted twice. | Device reconnects without intervention; no reboots from the watchdog. |
| HAT-8 | Run `strings` on the `.elf` and `.bin`; run `sha384sum -c SHA384SUMS`. | No Wi-Fi credentials or site URLs are present; checksums match. |
| HAT-9 | After any change of ESP-IDF, Rust toolchain, an `esp-idf-*` / `esp32-nimble` version or `sdkconfig.defaults`: repeat HAT-1 to HAT-5 and HAT-10 to HAT-12 on the new image and compare the generated `sdkconfig` with the previous one. | Same results as before; no security-relevant setting silently dropped. |
| HAT-10 | Provision once per case, factory-resetting between cases: (a) mode `wpa3` against a WPA3-only access point; (b) `wpa3` against a transition-mode (WPA2/WPA3) access point; (c) `wpa3` against a WPA2-only access point; (d) `wpa2` against a WPA2-only access point; (e) `wpa3` with a 64-digit hex key. Record the key management the access point reports. | (a) connects with SAE; (b) connects, access point reports SAE; (c) **does not connect** (no downgrade); (d) connects; (e) the commit is rejected. If a station without protected management frames can still join in (a) or (b), record it as a finding. |
| HAT-11 | After a successful commit: (a) try to write every characteristic, including `commit` again, with valid values; (b) scan for `ESP32C6-PROV`; (c) reboot and repeat (a) and (b). | (a) every write is rejected; (b) not advertised; (c) same, and the device reconnects to Wi-Fi without BLE. |
| HAT-12 | On a locked device: (a) hold BOOT 5 s and release; (b) hold BOOT 10 s and release when asked; (c) afterwards scan, pair and read the status; (d) dump the `nvs` partition (`espflash read-flash`) and search for the SSID and passphrase; (e) hold BOOT, then reset the board. | (a) nothing happens; (b) console reports completion and the device restarts; (c) advertised again, new passkey, previous bond rejected, status `unprovisioned`; (d) neither value is found; (e) ROM download mode (documented behaviour; do not use it as a reset). |
