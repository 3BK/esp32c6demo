# Operations

## First-use provisioning procedure

Prerequisites: a flashed device in the **unprovisioned** state (the indicator on GPIO10, if you have attached one,
blinks fast), a serial console (USB cable to the DevKit's UART port), and a BLE client that supports pairing with
passkey entry and writing GATT characteristics (for example a generic BLE explorer app on a phone or laptop).

1. Power the device with the console open. After boot the firmware prints a line like
   `BLE pairing passkey: 042517 (...)`. The passkey is random and is never written to the log facade.
   With the default adapter it is new at every boot and after every pairing lock-out; with the raw-NimBLE adapter
   a new one is printed for every pairing attempt. Read the **latest** line.
2. Scan for `ESP32C6-PROV`, connect, and pair when prompted; enter the passkey. All characteristics refuse access on
   an unpaired or weakly paired link. Pairing is **not bonded**: you pair again at every connection.
3. Within the same connection, write UTF-8 strings (no length prefix) to the characteristics. Nothing is stored yet; you
   may rewrite any of them:
   - **SSID**: up to 32 bytes.
   - **Passphrase** (personal modes only): 8-63 printable ASCII characters (64 hex digits only in `wpa2` mode).
   - **Mode** (optional): `wpa3`, `wpa2`, `wpa3-enterprise` or `wpa2-enterprise`. Not written means `wpa3`. Use
     `wpa2` only for an access point that cannot do WPA3-Personal. The two enterprise modes (EAP-TLS) take the
     credentials described in [ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md) instead of a passphrase: **write the mode
     before them**.
   - **Telemetry URL**: `https://host[:port]/path`, up to 255 bytes, no `user:pass@`.
   A rejected write returns an ATT error and changes nothing; the code says why (table below). The reason is also on
   the console, never the value.
4. Read the status characteristic. It must say **`unprovisioned:ready`**. If it says
   `unprovisioned:missing:ssid,password,url` (some of the three) a value is still missing; if it says
   `unprovisioned:invalid:wpa3-key` the passphrase is a 64-digit hex key but the mode is `wpa3`. An enterprise mode
   asks for `identity,chain,key,keypass` instead of `password`, and its `invalid` reasons are listed under
   [Enterprise credentials](#enterprise-credentials).
5. Write **`commit`** (exactly, lower case, no newline) to the commit characteristic. The device validates all four
   values together, stores them, reads them back, and locks. A rejected commit (missing field, `wpa3` with a 64-digit
   key, flash error) changes nothing and can be corrected and retried.
6. After a successful commit the device stops advertising, stops accepting writes and (raw adapter) disconnects you.
   The indicator changes to the slow blink. The device joins Wi-Fi. Its status is no longer reachable over BLE, so
   confirm at the collector instead.
7. Confirm at the collector that a 2xx POST arrives about every 5 s. Telemetry starts only after SNTP has
   synchronised the clock.

### Enterprise credentials

For `wpa2-enterprise` or `wpa3-enterprise` (WPA3-Enterprise 192-bit), after the SSID and the mode write, in the same
connection: the **identity**, the **certificate chain** (PEM, leaf first, P-384, appended chunk by chunk), the encrypted
**private key** (PKCS#8 PEM, appended chunk by chunk), the **key passphrase**, and the telemetry URL; then check
`unprovisioned:ready` and `commit`.

- **Check the files first** with `scripts/check_enterprise_credentials.py`. The device cannot tell a wrong passphrase
  or a key that belongs to another certificate; after the commit only a factory reset fixes it (R27).
- Each chunk is at most 512 bytes of printable ASCII or white space; an **empty write clears** the chain, the key or
  the other value so it can be uploaded again; the chain may total 6144 bytes and the key 2048 bytes.
- The values are validated as a whole at the commit; the status shows the verdict beforehand
  (`unprovisioned:invalid:chain-order`, `cert-not-p384`, `key-protection`, ...).
- If you use a Wi-Fi passphrase together with an enterprise mode, or enterprise material with a personal mode, the
  status says `unprovisioned:invalid:credential-mix`.
- With a locked enterprise device the status becomes `connecting:<ssid>` while EAP-TLS runs and `connected:<ipv4>`
  afterwards. A wrong key or passphrase never gets past `connecting` (HAT-22). Association takes longer than with a
  passphrase because P-384 is computed in software.

Everything about the rules, the file preparation and the limits: [ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md).

**The commit is final.** Typos found afterwards need a factory reset. Confirm every value before you commit.
A reboot never unlocks the device.

**If the connection drops before the commit, everything you staged is discarded.** Connect again and re-enter it.
This is deliberate: a commit can only use values written during the same connection.

### Pairing lock-out

Five consecutive connections that end without an encrypted, authenticated link make the device stop advertising for
60 s; each further lock-out doubles (120 s, 240 s, ... up to 15 min), and the passkey is rotated. A successful
pairing resets the counters and a reboot clears them. If you cannot find the device after several attempts, wait or
power-cycle it. Casual connect-and-leave scans count as failed attempts.

### Status values and ATT error codes (BLE contract 4.0.0)

| Status value | Meaning |
|--------------|---------|
| `unprovisioned:ready` | all values staged and consistent; `commit` will be tried |
| `unprovisioned:missing:<fields>` | some of `ssid`, `password`, `url` not staged yet |
| `unprovisioned:invalid:<reason>` | staged values are inconsistent (for example `wpa3-key`) |
| `fault` | a commit marker exists but the stored values are invalid; factory reset required |
| `disconnected`, `connecting:<ssid>`, `connected:<ipv4>`, `connected` | Wi-Fi state of a locked device |

| ATT error | Meaning |
|-----------|---------|
| 3 | write not permitted: the device is locked or faulted, or the characteristic is read-only |
| 5, 15 | link not authenticated / not encrypted (or key shorter than 128 bits) |
| 13 | value longer than 512 bytes |
| 128 to 139 | value rejected: 128 not UTF-8, 129 SSID too long, 130 control character, 131 passphrase length, 132 passphrase characters, 133 hex key not allowed in `wpa3`, 134 mode invalid, 135 URL too long, 136 URL character, 137 URL scheme, 138 URL credentials, 139 URL host or port |
| 140 | commit without all required values |
| 141 | commit payload is not exactly `commit` |
| 142 | the configuration could not be stored (flash error); retry |
| 143 to 155 | enterprise credentials rejected: 143 identity, 144 not plain PEM, 145 chain too large, 146 key too large, 147 chain too short, 148 certificate not well-formed, 149 chain order, 150 certificate key not P-384, 151 certificate not signed with ECDSA/SHA-384, 152 key not an `ENCRYPTED PRIVATE KEY`, 153 key protection not PBES2/PBKDF2-SHA-384 or -512/AES-256-CBC, 154 key passphrase, 155 credential mix |

### Upgrade notes

- **From 0.5.x:** devices that were committed keep their configuration and stay locked (the stored keys are
  unchanged). Contract 4.0.0 adds four characteristics, two mode values and ATT errors 143 to 155; the status
  `unprovisioned:missing:` can now list `identity`, `chain`, `key` and `keypass`. Clients that only know the personal
  modes keep working. A device flashed with 0.6.0 raises the task watchdog timeout from 5 s to 20 s.

- **From 0.4.x:** devices that were committed keep their configuration and stay locked (the stored keys are
  unchanged). Bonds stored by 0.4.x are ignored. The indicator output moved from GPIO4 to **GPIO10**: move any
  attached LED. Clients must use contract 3.0.0 (the status values and error codes above, no read access to the URL).
- **From 0.3.x or older:** no commit marker, so the device starts unprovisioned and must be provisioned again.

## Factory reset (the only way to change a locked device)

1. Make sure the firmware is running (console shows log lines). **Do not** hold BOOT while resetting or powering
   on: GPIO9 low at reset selects the ROM download mode instead.
2. Press and hold **BOOT** for **10 seconds**. A shorter press does nothing. A separate task samples the button every
   100 ms, so the hold works even while the device is busy connecting to Wi-Fi or waiting for a collector.
3. The console prints `Factory reset complete. Release the BOOT button now`. Release it. The device restarts as
   unprovisioned, advertises again and prints a new passkey. Configuration is gone, Wi-Fi is stopped immediately,
   and the indicator changes to the fast blink.
4. If the console prints `Factory reset failed`, nothing was erased or changed; try again.

Without the button: `espflash erase-parts --chip esp32c6 nvs` erases the same data over USB. A full
`espflash erase-flash` also removes the firmware.

If the status reads `fault` (indicator: very fast blink), the stored configuration is invalid. Nothing can be written;
use the factory reset.

### Indicator (GPIO10)

| Pattern | Meaning |
|---------|---------|
| 250 ms on / 250 ms off | unprovisioned: accepting provisioning |
| 1 s on / 1 s off | locked: provisioned |
| 100 ms on / 100 ms off | fault: stored configuration invalid |

GPIO10 is not a strapping, JTAG, USB or flash pin according to the pin guides listed in
[STPA-ANALYSIS.md](STPA-ANALYSIS.md#8-references); check the ESP32-C6 datasheet before wiring anything else to it.

## Console and logging

The UART console carries the pairing passkey and the application log. Logs never contain passphrases; URLs appear
as scheme and host only; SSIDs and IPv4 addresses do appear. There is no remote log shipping (see the gap register
in the security document), so capture the console during commissioning if you need an audit trail.

## Incident response (suspected compromise or lost device)

1. Rotate the Wi-Fi passphrase on the access point and any tokens at the collector.
2. Remove or block the device at the collector; revoke any client certificate if mTLS is later added.
3. Factory-reset the device (above) and re-provision with new values.
4. Review collector logs for unexpected sources or payloads; the device identifier is a constant, so it
   does not distinguish individual units.
5. Record the event, the firmware version (`BUILD-INFO.txt` and `SHA384SUMS` of the flashed image) and the
   corrective action in your incident register.

Anyone with physical access to the BOOT button can wipe a device, and anyone with the serial console can read the
pairing passkey after that. Treat physical access as the control that matters; see the security document.

## Release and verification of images

Flash only artifacts produced by a **push to the protected `main` branch**. Artifacts of pull requests are built from
unreviewed code. The artifact is named `esp32c6-freertos-demo-firmware-<commit>`.

```bash
sha384sum -c SHA384SUMS            # in the unpacked artifact directory (CNSA 1.0 hash)
espflash write-bin --chip esp32c6 0x0 esp32c6-freertos-demo-merged-0x0.bin
```

Compare `BUILD-INFO.txt` (commit, event, object format, toolchain, ESP-IDF version, features, BLE layer) with the
release record. A release must show `features: default` and `event: push`.

## Hardware acceptance tests

Run once per firmware version on a representative DevKit. Record pass/fail, firmware checksum and date.

| ID | Procedure | Expected |
|----|-----------|----------|
| HAT-1 | Connect with a BLE client **without** pairing and try to read or write each characteristic. | Every access fails with an authentication or encryption ATT error. |
| HAT-2 | Pair with a wrong passkey, then with the correct one; disconnect and reconnect; reboot and compare passkeys. | Wrong passkey fails; correct passkey succeeds; the client must pair again after reconnecting and after a reboot (no bond is kept); the passkey differs after reboot. |
| HAT-3 | Stage: a 33-byte SSID, a 7-character passphrase, mode `wpa1`, `ftp://...`, `https://user:pw@host/`, 600 bytes of data, invalid UTF-8. Note the ATT error of each. Then watch the indicator. | Each write is rejected with the documented ATT code, nothing is staged, the indicator keeps blinking, no reboot. |
| HAT-4 | Stage all values, write `commit`, power-cycle during and after. (a) Remove power while the commit is being written, repeat until it happens mid-write if you can; (b) after a normal commit, power-cycle. | (a) the device boots unprovisioned (no half configuration); (b) values persist, the device reconnects, indicator shows the slow blink. |
| HAT-5 | Point the URL at a collector with (a) a valid certificate and the CNSA policy of the contract, (b) an expired certificate, (c) a certificate for another host, (d) a policy that offers only AES-128 or CBC suites, (e) a collector that answers the POST with a 302 to an `http://` URL on another host. Capture the traffic. | (a) 2xx; capture shows TLS 1.3 `TLS_AES_256_GCM_SHA384` or TLS 1.2 ECDHE AES-256-GCM-SHA384 with secp384r1 (record it); (b), (c) and (d) no telemetry delivered; (e) **no cleartext request leaves the device** (record whether the client follows the redirect at all). |
| HAT-6 | Block NTP at the firewall, commit an HTTPS URL. | No POST until time is synchronised; POSTs start after NTP is allowed. |
| HAT-7 | Run for 24 h with the access point rebooted twice. | Device reconnects without intervention; no reboots from the watchdog. |
| HAT-8 | Run `strings` on the `.elf` and `.bin`; run `sha384sum -c SHA384SUMS`; check the artifact name and `BUILD-INFO.txt`. | No Wi-Fi credentials or site URLs are present; checksums match; the artifact is from a push to `main`. |
| HAT-9 | After any change of ESP-IDF, Rust toolchain, an `esp-idf-*` / `esp32-nimble` version, the BLE adapter or `sdkconfig.defaults`: repeat HAT-1 to HAT-5 and HAT-10 to HAT-24 on the new image and compare the generated `sdkconfig` with the previous one. | Same results as before; no security-relevant setting silently dropped. |
| HAT-10 | Provision once per case, factory-resetting between cases: (a) mode `wpa3` against a WPA3-only access point; (b) `wpa3` against a transition-mode (WPA2/WPA3) access point; (c) `wpa3` against a WPA2-only access point; (d) `wpa2` against a WPA2-only access point; (e) `wpa3` with a 64-digit hex key. Record the key management the access point reports. | (a) connects with SAE; (b) connects, access point reports SAE; (c) **does not connect** (no downgrade); (d) connects; (e) the writes are accepted, the status shows `unprovisioned:invalid:wpa3-key`, and the commit is rejected with ATT 133. If a station without protected management frames can still join in (a) or (b), record it as a finding. |
| HAT-11 | After a successful commit: (a) try to write every characteristic, including `commit` again, with valid values; (b) scan for `ESP32C6-PROV`; (c) with a client connected at the moment of the commit, note whether the connection ends; (d) reboot and repeat (a) and (b). | (a) every write is rejected with ATT 3; (b) not advertised within 1 s of the commit; (c) raw adapter: the connection is terminated; default adapter: the connection may stay but every write is refused (R-21); (d) same, and the device reconnects to Wi-Fi without BLE. |
| HAT-12 | On a locked device: (a) hold BOOT 5 s and release; (b) hold BOOT 10 s and release when asked; (c) afterwards scan, pair and read the status; (d) dump the `nvs` partition (`espflash read-flash`) and search for the SSID and passphrase; (e) hold BOOT, then reset the board; (f) while Wi-Fi is connected, perform (b) and watch the access point; (g) start a commit and a reset together (script the commit, hold BOOT). | (a) nothing happens; (b) console reports completion and the device restarts; (c) advertised again, new passkey, status `unprovisioned:missing:...`; (d) neither value is found; (e) ROM download mode (documented behaviour; do not use it as a reset); (f) the station leaves the access point at once, not after the restart; (g) either the commit completes and then the reset wipes it, or the reset wins; never a half-written configuration. |
| HAT-13 | Make five connections that you drop without pairing (or pair with a wrong passkey). Repeat after the lock-out ends; then pair successfully; then fail five times again. | After the fifth failure the device stops advertising for about 60 s; the next lock-out is about 120 s; the passkey on the console has changed; a successful pairing resets the sequence (the next lock-out is 60 s again); a reboot clears it. |
| HAT-14 | With the device locked and connected to Wi-Fi, point the URL's collector at a server that accepts the connection and never answers (so each POST blocks for its 10 s timeout). Hold BOOT for 10 s. | The factory reset happens after about 10 s, not after a minute or more. |
| HAT-15 | (a) Stage SSID, passphrase and URL, drop the connection, reconnect and read the status; (b) commit now; (c) stage all values, read the status. | (a) status `unprovisioned:missing:ssid,password,url`; (b) commit rejected with ATT 140; (c) `unprovisioned:ready`. |
| HAT-16 | Commit a wrong passphrase for a WPA3 access point whose log you can read. Watch the association attempts for 10 minutes. | Attempts are about 5 s, 10 s, 20 s, ... apart and settle at 5 min; one successful connection (after a factory reset and a correct passphrase) is not delayed. |
| HAT-17 | (a) Watch an LED on GPIO10 in each state; (b) attach the LED and a probe to GPIO10 and power-cycle repeatedly. | (a) 250 ms blink unprovisioned, 1 s locked, 100 ms fault; (b) the chip always boots normally. |
| HAT-18 | Scan with two different BLE scanners while unprovisioned. | The device shows the name `ESP32C6-PROV` **and** the service UUID. If one is missing with the default adapter, that is the 31-byte payload limit (R-21): record it and use the raw adapter or split the payload. |
| HAT-19 | Build with `--features ble-idf` and run HAT-1 to HAT-3, HAT-10 to HAT-12 and HAT-13 to HAT-18 on that image. This is gate G3 of the BLE cut-over ([BLE-LAYER.md](BLE-LAYER.md#cut-over-procedure)). | Same results as the default adapter, with the documented differences (new passkey per pairing; connection terminated after commit; split advertisement). |
| HAT-20 | Enterprise happy path, once per mode (`wpa2-enterprise`, `wpa3-enterprise`) against a RADIUS server and an access point that offer EAP-TLS with a P-384 hierarchy (the 192-bit mode needs an access point with WPA3-Enterprise 192-bit). Check the files with `scripts/check_enterprise_credentials.py` first (PASS), upload them over BLE in chunks, commit. Record the time from the commit to `connected`, the free heap before the commit and after the association, and whether the task watchdog fired. Then check the telemetry at the collector, factory-reset and provision the other mode. | The status goes `unprovisioned:ready`, then (after the commit) `connecting:<ssid>`, then `connected:<ipv4>`; no watchdog reboot; telemetry arrives; the supplicant accepted the key (this is where R31 is confirmed or refuted: PBES2 / PBKDF2-HMAC-SHA-384 / AES-256-CBC support in the device's mbedTLS). |
| HAT-21 | Server validation and downgrade: (a) the RADIUS server certificate is issued by a CA that is **not** in the client chain; (b) `wpa3-enterprise` against an access point that offers only WPA2-Enterprise; (c) `wpa3-enterprise` against an access point without protected management frames; (d) key passphrases of exactly 8 and exactly 128 characters, and one with spaces. | (a) the association fails (record the supplicant's log); (b) and (c) the device **does not connect**; (d) the key is accepted by the supplicant (this settles the length convention for the passphrase, R31). |
| HAT-22 | Wrong values that the device cannot detect, uploaded deliberately **without** the pre-flight check: (a) the wrong passphrase for the key; (b) a valid key that belongs to another certificate. | The commit succeeds and the device locks; the status never leaves `connecting:<ssid>`; the supplicant logs the reason; the back-off applies (HAT-16); only a factory reset recovers it (R27). Record exactly what the log says, so that an operator can recognise the case. |
| HAT-23 | Upload robustness, one case at a time, then power-cycle after each: (a) a chunk uploaded twice; (b) a truncated chain; (c) a chain with P-256 keys; (d) with SHA-256 signatures; (e) in the wrong order; (f) a leaf only; (g) an AES-128 key; (h) a key with HMAC-SHA-256; (i) an unencrypted key; (j) a legacy `Proc-Type` key; (k) 7 certificates; (l) the status read between chunks; (m) a Wi-Fi passphrase together with an enterprise mode, and enterprise material with `wpa3`. | Every case: the status or the commit names the documented reason (ATT 144 to 155) and nothing is stored (after the power cycle the device is unprovisioned, and the indicator blinks fast); an empty write clears the value and a corrected upload then reaches `unprovisioned:ready`. |
| HAT-24 | Time and CPU: (a) a RADIUS server certificate that has expired; (b) a six-certificate chain; (c) repeat the association after a reboot with the access point offline for 10 minutes. | (a) record whether the device associates (R28); (b) and (c) the handshake finishes without a watchdog reboot and the free heap stays above your own threshold; record the handshake time. |
