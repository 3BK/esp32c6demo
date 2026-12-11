# Operations

## Provisioning procedure

Prerequisites: a flashed device, a serial console (USB cable to the DevKit's UART port), and a BLE
client that supports pairing with passkey entry and writing GATT characteristics (for example a generic
BLE explorer app on a phone or laptop).

1. Power the device with the console open. After boot the firmware prints a line like
   `BLE pairing passkey: 042517 (valid until the next reboot)`. The passkey is random on every boot and is
   never written to the log facade.
2. Scan for `ESP32C6-PROV`, connect, and pair when prompted; enter the passkey. All characteristics
   refuse access on an unpaired link.
3. Write UTF-8 strings (no length prefix):
   - SSID characteristic: up to 32 bytes.
   - Passphrase characteristic: 8-63 printable ASCII characters, or 64 hex digits.
   - Telemetry URL characteristic: `https://host[:port]/path`, up to 255 bytes, no `user:pass@`.
   A rejected write returns an ATT error and changes nothing. The reason is on the console, never the value.
4. Subscribe to the status characteristic. Expect `connecting:<ssid>` then `connected:<ipv4>` within a
   few service cycles (5 s each).
5. Confirm at the collector that a 2xx POST arrives about every 5 s. Telemetry starts only after SNTP
   has synchronised the clock.

Notes: writing the SSID and the passphrase separately causes two revisions, so the device may briefly try
the new SSID with the old passphrase. Clearing the SSID (write an empty value) stops Wi-Fi.
Writing an identical value is a no-op.

## Factory reset

```bash
espflash erase-parts --chip esp32c6 nvs
```

Erases the Wi-Fi settings, telemetry URL and stored BLE bonds. The device then boots unprovisioned and
advertises again. A full `espflash erase-flash` also removes the firmware.

## Console and logging

The UART console carries the pairing passkey and the application log. Logs never contain passphrases;
URLs appear as scheme and host only; SSIDs and IPv4 addresses do appear. There is no remote log shipping
(see the gap register in the security document), so capture the console during commissioning if you need
an audit trail.

## Incident response (suspected compromise or lost device)

1. Rotate the Wi-Fi passphrase on the access point and any tokens at the collector.
2. Remove or block the device at the collector; revoke any client certificate if mTLS is later added.
3. Factory-reset the device (above) and re-provision with new values. Unpair the device on BLE clients.
4. Review collector logs for unexpected sources or payloads; the device identifier is a constant, so it
   does not distinguish individual units.
5. Record the event, the firmware version (`BUILD-INFO.txt` and `SHA256SUMS` of the flashed image) and the
   corrective action in your incident register.

## Release and verification of images

```bash
sha256sum -c SHA256SUMS            # in the unpacked artifact directory
espflash write-bin --chip esp32c6 0x0 esp32c6-freertos-demo-merged-0x0.bin
```

Compare `BUILD-INFO.txt` (commit, object format, toolchain, ESP-IDF version, features) with the release
record. A release must show `features: default`.

## Hardware acceptance tests

Run once per firmware version on a representative DevKit. Record pass/fail, firmware checksum and date.

| ID | Procedure | Expected |
|----|-----------|----------|
| HAT-1 | Connect with a BLE client **without** pairing and try to read or write each characteristic. | Every access fails with an authentication or encryption ATT error. |
| HAT-2 | Pair with a wrong passkey, then with the correct one; reboot and compare passkeys. | Wrong passkey fails; correct passkey succeeds; passkey differs after reboot. |
| HAT-3 | Write: a 33-byte SSID, a 7-character passphrase, `ftp://...`, `https://user:pw@host/`, 600 bytes of data, invalid UTF-8. Then watch the LED on GPIO4. | Each write is rejected with an ATT error, nothing changes, the LED keeps blinking, no reboot. |
| HAT-4 | Provision, power-cycle. | Values persist and the device reconnects; no re-provisioning needed. |
| HAT-5 | Point the URL at a collector with (a) a valid certificate, (b) an expired certificate, (c) a certificate for another host. Capture the handshake with a TLS analyser. | (a) 2xx and logged; (b) and (c) no telemetry delivered. Record the negotiated TLS version and cipher suite against your organisation's policy. |
| HAT-6 | Block NTP at the firewall, provision an HTTPS URL. | No POST until time is synchronised; POSTs start after NTP is allowed. |
| HAT-7 | Run for 24 h with the access point rebooted twice. | Device reconnects without intervention; no reboots from the watchdog. |
| HAT-8 | Run `strings` on the `.elf` and `.bin`; compare `sha256sum -c`. | No Wi-Fi credentials or site URLs are present; checksums match. |
| HAT-9 | After any change of ESP-IDF, Rust toolchain or an `esp-idf-*` / `esp32-nimble` crate version: repeat HAT-1 to HAT-5 on the new image and compare the generated `sdkconfig` with the previous one. | Same results as before; no security-relevant setting silently dropped. |
