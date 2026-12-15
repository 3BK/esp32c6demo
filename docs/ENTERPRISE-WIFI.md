# Enterprise Wi-Fi (WPA2-Enterprise and WPA3-Enterprise 192-bit, EAP-TLS)

Added in 0.6.0 at the request: *"the user can also request wpa2-enterprise or wpa3-enterprise when connecting by
Bluetooth the first time; load the P-384 PEM chain, a P-384 PKCS#8 PEM key and the PKCS#8 passphrase once; any change
needs a reset."* Everything below is the interpretation that was built. **None of it has been compiled or run on
hardware**; what is assumed or unverified is listed in [section 8](#8-assumptions-and-what-is-not-verified).

> **Availability in 0.9.0: the enterprise modes need a working hardware vault.** The follow-up requirement of 0.7.0
> was a key held in a hardware key store that it never leaves; that cannot be built on the ESP32-C6 (the chip has no
> key store that can hold or use a P-384 key, and the radio driver takes the key as a buffer:
> [KEY-PROTECTION.md](KEY-PROTECTION.md)). What 0.9.0 builds instead: on `kek-init` the device draws a random 256-bit
> *handle*; the **HMAC peripheral derives the key-encryption key (KEK)** from an eFuse key and that handle; at the
> commit the device decrypts the uploaded PKCS#8 key with its passphrase (in slices, so the other tasks keep running),
> checks it, encrypts the DER with **AES-256-GCM** under the KEK, and stores only that ciphertext and the handle. At
> every boot the vault derives the KEK again and opens the record so the unit can join Wi-Fi. The key and the
> passphrase are never stored. A board **without** a usable eFuse HMAC key (the probe fails) **refuses the first
> enterprise write** (ATT error 156). 0.8.0 kept the KEK in ESP-TEE, which needs ESP-IDF and has no counterpart under
> `esp-hal` (replaced in 0.9.0). Everything in the rest of this document applies to a board that has the key.
## 1. What you get

| Mode value | Meaning | Wi-Fi security | Authentication |
|------------|---------|----------------|----------------|
| `wpa3` (default) | WPA3-Personal | SAE, protected management frames | passphrase |
| `wpa2` | WPA2-Personal | CCMP | passphrase |
| `wpa2-enterprise` | WPA2-Enterprise | CCMP | **EAP-TLS** with the uploaded credentials |
| `wpa3-enterprise` | **WPA3-Enterprise 192-bit** (Suite-B) | GCMP-256, BIP-256, protected management frames required, Suite-B EAP-TLS ciphers | **EAP-TLS** with the uploaded credentials |

`wpa3-enterprise` is the 192-bit mode on purpose: the credentials are P-384, the aim is CNSA alignment, and
[CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md) names WPA3-Enterprise 192-bit as the one CNSA-aligned Wi-Fi mode (gap G1). A
128-bit WPA3-Enterprise mode is not offered; if your access point does not support the 192-bit mode, use
`wpa2-enterprise` or ask for a third mode.

The mode is chosen at first use, exactly like WPA3 or WPA2, and locked with everything else. The choice and the
credentials can only change after a physical **personality reset** (the factory reset) ([OPERATIONS.md](OPERATIONS.md#factory-reset-the-only-way-to-change-a-locked-device)).

## 2. What you must prepare

Four items besides the SSID and the telemetry URL:

| Item | Characteristic | Rule |
|------|----------------|------|
| EAP identity | `wifi_identity` | 1 to 64 printable ASCII characters, no spaces (for example `device-0001@example.test`) |
| Certificate chain (PEM) | `enterprise_chain` | the **leaf** certificate first, then its issuing CA certificates, each issued by the next; 2 to 6 certificates, at most 6144 bytes |
| Private key (PEM) | `enterprise_key` | one `ENCRYPTED PRIVATE KEY` block (PKCS#8), at most 2048 bytes |
| Key passphrase | `enterprise_key_passphrase` | 8 to 128 printable ASCII characters |

The identity was not in the request. It is required because EAP-TLS sends an identity, and the device cannot derive
one from the certificate without a certificate parser; failing at the commit is clearer than a silent failure at the
RADIUS server.

### 2.1 Algorithms the device insists on

| Part | Required |
|------|----------|
| Every certificate: public key | EC **P-384** (`secp384r1`) |
| Every certificate: signature | `ecdsa-with-SHA384` |
| Chain order | each certificate issued by the next (issuer name equals the next subject name) |
| Key container | PKCS#8 `EncryptedPrivateKeyInfo`, PEM label `ENCRYPTED PRIVATE KEY` |
| Key protection | PBES2 with **PBKDF2** using **HMAC-SHA-384 or HMAC-SHA-512** (at least 1000 iterations) and **AES-256-CBC** |

This is stricter than OpenSSL's defaults (which use HMAC-SHA-256 for PBKDF2). That is deliberate (CNSA direction), and
the refusal names the problem ([section 5](#5-what-the-status-and-the-errors-tell-you)).

### 2.2 Producing the files (OpenSSL 3)

```bash
# 1. The chain: leaf first, then the issuing CA(s), root last if you want it as an extra anchor.
cat leaf.pem issuing-ca.pem root.pem > chain.pem

# 2. The key, converted to the protection the device requires (asks for the old and the new passphrase).
openssl pkcs8 -topk8 -in leaf.key -out key.p8.pem \
    -v2 aes-256-cbc -v2prf hmacWithSHA384 -iter 10000
```

A higher `-iter` is stronger in transit but lengthens the commit: the device decrypts the key once, in software, in
slices ([section 8](#8-assumptions-and-what-is-not-verified)); the device accepts 1000 to 20000.

### 2.3 Check them before the upload (do not skip this)

The device is write-once. After the commit, a key that belongs to another certificate can only be fixed with a
personality reset. Since 0.8.0 the device decrypts the key at the commit, so it **refuses a wrong passphrase itself**
(ATT 154) and a key whose **embedded** public point is not the leaf certificate's (ATT 159). It cannot match a key that
carries no public point, and **OpenSSL 3 writes PKCS#8 EC keys without it**, so for those keys only the pre-flight script
can tell (R27). `scripts/check_enterprise_credentials.py` applies the device's rules rule for rule and adds the
elliptic-curve comparison the device cannot make:

```bash
pip install cryptography                     # for the cryptographic part
export KEY_PASSPHRASE='...'                  # or you are prompted; never put it on the command line
python3 scripts/check_enterprise_credentials.py --chain chain.pem --key key.p8.pem \
    --identity device-0001@example.test --chunk-size 200
```

`PASS` means: the device will accept the files (including 1000 to 20000 PBKDF2 iterations), every certificate is validly
signed by the next one and is within its validity period today, the passphrase decrypts the key, it is an EC P-384 key,
and it **belongs to the first certificate**. The script never prints the key or the passphrase.

## 3. Uploading over Bluetooth

Follow [OPERATIONS.md](OPERATIONS.md#first-use-provisioning-procedure); the enterprise-specific part is this.

1. Pair as usual (passkey on the serial console).
2. Write the SSID, then the mode `wpa3-enterprise` (or `wpa2-enterprise`). **Write the mode before the credentials**:
   until then the device treats the credentials as a mix with the default personal mode and the status says so.
3. Write `kek-init` to `enterprise_kek`: the vault draws a fresh handle for this connection and holds it in RAM
   (ATT 157 if one exists, 158 if there is no working vault). Nothing is written to flash and no key is returned;
   the handle dies with the connection unless a commit completes.
4. Write the identity.
5. Write the **chain** to `enterprise_chain` in chunks and the **key** to `enterprise_key` in chunks. Every write
   is *appended*; each write is at most 512 bytes of printable ASCII or white space, but the ATT default MTU is 23
   bytes: negotiate a larger MTU and use **chunks of at most 244 bytes**
   ([BLE-LAYER.md](BLE-LAYER.md#writes-larger-than-the-default-mtu)); you may split anywhere. An **empty write
   clears** the value so you can start that value again.
6. Write the passphrase to `enterprise_key_passphrase` and the telemetry URL.
7. Read the status. It must say `unprovisioned:ready`. Anything else says what is wrong, and `kek` among the
   missing fields means `kek-init` has not run in this connection ([section 5](#5-what-the-status-and-the-errors-tell-you)).
8. Write `commit`. The device validates everything, decrypts the key with the passphrase (software PBKDF2: seconds,
   done in slices of 64 iterations with a yield between them, so the BLE link, the reset button and the watchdog
   supervisor keep running), has the vault seal it, writes the handle and the new configuration to flash (the
   executor is stopped for the duration of each flash operation, R42), reads them back, and locks. The passphrase,
   the PEM, the DER and the KEK are then scrubbed. The answer to the write arrives when the work is done: allow it
   several seconds.

If the connection drops before the commit, everything staged is discarded **and the handle is forgotten**, and you
start again with a new `kek-init`. A personality reset while a commit is running makes the commit abandon itself at
its next slice. A write that your client repeated after a timeout appends a chunk twice; the commit catches it
(`pem-format` or `chain-invalid`), you clear that value with an empty write and upload it again.

Do not use a Wi-Fi passphrase in an enterprise mode: staging `wifi_password` with an enterprise mode, or enterprise
material with a personal mode, is refused as `credential-mix`.

## 4. What the device does with them

On the first pass of the Wi-Fi task after the lock (`src/fw/wifi.rs`), and after every boot of a locked device:

| Step | What |
|------|------|
| 1 | the vault derives the KEK from the stored handle and opens the sealed record; the plain PKCS#8 DER is held in a `SecretBytes` |
| 2 | the library decides the security level (`status::select_security`): `Wpa2Enterprise` or `Wpa3Enterprise192` |
| 3 | `src/fw/wifi.rs` maps it to an `esp-radio` EAP station configuration: the identity, **every certificate after the leaf as trust anchors** for the RADIUS server's certificate, the **whole chain as the client certificate**, and the DER key; for `wpa3-enterprise` protected management frames are required and the Suite-B 192-bit mode is requested |
| 4 | the opened DER is dropped (scrubbed) as soon as the driver has its own copy |
| 5 | the station starts and associates with the existing back-off (REQ-REL-001); the status becomes `connecting:<ssid>`, then `connected:<ipv4>` |

**The configuration type and its field names are guesses** (R45): the file's header lists what was seen in the
`esp-hal` examples and what was not. In `esp-radio` 0.17 the type was `EapClientConfig` (`with_identity`,
`with_ca_cert`, ...); the 1.0 release candidate's names, how the certificate, the key and a null password are passed,
and how "protected management frames required" is expressed were not read. Whether the driver's key parser accepts a
plain PKCS#8 DER is checked by HAT-32.

If the driver takes `'static` slices, the buffers live in a `StaticCell` for the rest of the boot (there is no
`Box::leak`); the chip restarts at every personality reset, which is the only way the credentials can change. The
driver's own copies cannot be scrubbed (R33). A personality reset asks the Wi-Fi task to leave the access point
(`radio_stop`), waits for it to say so (`radio_stopped`), then restarts the chip.

## 5. What the status and the errors tell you

`unprovisioned:missing:<fields>` uses these names: `ssid`, `kek`, `identity`, `chain`, `key`, `keypass`, `url` (an enterprise mode
asks for `identity`, `chain`, `key`, `keypass` instead of `password`). `unprovisioned:invalid:<reason>` and the ATT error of a
rejected write or commit:

| Reason (status) | ATT | Meaning |
|-----------------|-----|---------|
| `identity-invalid` | 143 | identity empty, longer than 64 bytes, or not printable ASCII without spaces |
| `pem-format` | 144 | not plain PEM: non-ASCII byte, unclosed block, text between blocks, bad base64, wrong label |
| `chain-too-large` | 145 | more than 6144 bytes, or more than 6 certificates |
| `key-too-large` | 146 | more than 2048 bytes |
| `chain-too-short` | 147 | fewer than 2 certificates: the leaf needs an issuer as trust anchor |
| `chain-invalid` | 148 | a certificate is not well-formed |
| `chain-order` | 149 | a certificate was not issued by the next one (wrong order, or an unrelated certificate) |
| `cert-not-p384` | 150 | a certificate carries a key that is not EC P-384 (P-256, RSA, ...) |
| `cert-signature` | 151 | a certificate is not signed with ECDSA and SHA-384 |
| `key-invalid` | 152 | not exactly one `ENCRYPTED PRIVATE KEY` block (unencrypted and legacy keys are refused), or (at the commit) a key that is not an EC P-384 key |
| `key-protection` | 153 | not PBES2 / PBKDF2 with HMAC-SHA-384 or -512 / AES-256-CBC, or fewer than 1000 or more than 20000 iterations |
| `keypass-invalid` | 154 | passphrase not 8 to 128 printable ASCII characters, **or (at the commit) it does not decrypt the key** |
| `credential-mix` | 155 | a Wi-Fi passphrase with an enterprise mode, or enterprise material with a personal mode |
| `keystore` | 156 | the device cannot protect an enterprise private key at the level this build requires (no usable eFuse HMAC key, so no working vault); refused at the **first** enterprise write (mode, `kek-init`, identity, chain, key or key passphrase), nothing is staged ([KEY-PROTECTION.md](KEY-PROTECTION.md)) |
| `kek-exists` | 157 | `kek-init` when a handle already exists for this connection (a stale one found at boot is erased; send it again) |
| `vault` | 158 | the vault is unavailable or failed (`kek-init`, or the seal at the commit; a used KEK is destroyed) |
| `key-cert-mismatch` | 159 | the key carries a public point that is not the one in the leaf certificate |

The full ATT table is in [OPERATIONS.md](OPERATIONS.md#status-values-and-att-error-codes-ble-contract-510).

## 6. Design decisions

| Decision | Reason |
|----------|--------|
| Key-store policy gate in front of everything enterprise | The device refuses instead of staging a private key it cannot seal: no usable eFuse key, no enterprise mode (and no software fallback: a KEK kept in flash would sit next to its own lock). |
| The KEK is derived (eFuse key and a random handle), lives for one encryption, and every commit has its own handle | The client never sees it, an IV can never repeat under it, and a leftover handle cannot outlive its personality (REQ-VAULT-001, -002, -007). |
| The key is decrypted on the device and only its sealed DER is stored | The passphrase is checked where the key is and neither is stored; a flash dump holds a ciphertext (REQ-VAULT-003, -004). |
| PBES2 decryption in the library, in safe Rust, in slices | No crypto crate could be added (no network to resolve versions); it is checked against OpenSSL known answers; it is unreviewed (R37) and slow in software (R38); slicing keeps the executor free (REQ-EMB-001). |
| Same stage, commit, lock lifecycle | no new way to change a deployed device (STPA UCA-2.1); credentials follow the rules of every other setting |
| Chain and key uploaded as appended chunks | an attribute write holds at most 512 bytes (244 at a negotiated MTU of 247); a three-certificate P-384 chain is about 2.4 KB |
| Whole chain validated only at the commit | a partial upload cannot be judged; the status shows the verdict as soon as the data is complete |
| Strict PEM and base64; no legacy encrypted-PEM headers | less parser surface (CWE-20) and nothing to be lenient about: the files are produced once by a tool |
| Own minimal DER reader instead of a crypto or X.509 crate | no new dependency, the code only answers "which algorithms", never panics, and is unit-tested with real OpenSSL output and truncation and corruption sweeps |
| At least two certificates; the issuers are the trust anchors | a client that does not validate the RADIUS server is open to a rogue access point; WPA3-Enterprise requires CA validation. Assumption that the server certificate was issued by a CA in the client chain: R30 |
| `wpa3-enterprise` = 192-bit | P-384 credentials, CNSA direction (section 1) |
| PBKDF2 with SHA-384 or SHA-512 and AES-256-CBC required, 1000 to 20000 iterations | CNSA-style protection of the key in transit; the cap bounds the total work; refusal is explicit and named |
| The chain and the sealed record in the configuration store, written to the inactive slot, marker last | a power cut leaves the previous configuration or an unmarked slot that is ignored (REQ-STORE-001..004) |
| Radio-driver calls only in `src/fw/wifi.rs` | the rule that the library stays free of hardware; the validator fails if ESP-IDF supplicant calls appear |

## 7. What it does not protect

| Topic | Statement |
|-------|-----------|
| BLE link | The private key and its passphrase cross a BLE link protected with P-256 and AES-128 (CNSA gap G2, risk R16). The AES-256 envelope protects the key on the wire, but the passphrase travels the same link. Provision in a controlled place; an application-layer secure channel would close it. |
| Key store | **A key used inside the key store is not built** (R32): the ESP32-C6 cannot hold a P-384 key in hardware and the radio driver needs the key in RAM. At rest the key is a ciphertext under a KEK that only the HMAC peripheral can compute (R39, R40, R47: the backend is unverified, any code on the device can ask for the KEK, SHA-256 only). The key is in firmware-visible RAM while Wi-Fi runs (R33). |
| Physical access | The personality reset still wipes the credentials by design (R14); it also destroys them. |
| Server certificate validity period | The radio driver may have a switch for the time check, and its default and its name in `esp-radio` were not confirmed. If the check is on, the device has no trusted time before the association, so a server certificate may be refused as not yet valid and the association would fail (R28, HAT-24). The firmware does not touch it. |
| Storage history | Until 0.7.x the key and its passphrase were stored together in plaintext (R29); since 0.8.0 only the sealed record is stored. A device committed in an enterprise mode by 0.6.x or 0.7.x has no sealed record: it is faulted and needs a personality reset. |
| Revocation | No CRL or OCSP. |

## 8. Assumptions and what is not verified

Not run: build, unit tests of the firmware wiring, hardware. In addition:

| Item | Status |
|------|--------|
| The `esp-radio` EAP station configuration (type, field names, how certificate, key and a null password are passed, PMF required, Suite-B) | **guessed** from the file layout of `esp-radio` and from 0.17's `EapClientConfig`; **not compiled** (R45) |
| Key handed to the driver as DER with a null password | the key is plain PKCS#8 DER (no passphrase); whether the driver accepts it is HAT-32 (R31) |
| The device's own PBES2 decryption (`pbes2.rs`) | checked against OpenSSL known answers and a stepper twin in Python; **never compiled by its author**, unreviewed (R37); the slice duration is HAT-33 (R38) |
| WPA3-Enterprise through "WPA2-Enterprise threshold + PMF required + 192-bit" | whether this refuses a WPA2-Enterprise access point is checked by HAT-21 |
| Time and CPU | software P-384 handshakes next to the BLE stack and TLS: the heap needs (HAT-35) and the handshake time (HAT-20, HAT-24) are unmeasured; the supervisor's 5 s deadline assumes the Wi-Fi task keeps reporting while it waits |
| Issuer name comparison by bytes | RFC 5280 requires equal encodings for the usual case; a chain whose issuer and subject names are encoded differently would be refused as `chain-order` |
| CA flags, key usage, extended key usage | not checked on the device; the pre-flight tool verifies the signatures but not the CA flags either |
| The radio stop protocol (`radio_stop`, `radio_stopped`) before the restart | written, not run; whether the station really leaves the access point before the chip restarts is HAT-28 |
| The key store level | measured by a vault probe at boot (R34); the whole hardware backend is unverified (R39, HAT-30 to HAT-34); no probe answer leaves the level at `none`, which refuses enterprise credentials |

## 9. Questions for the owner

1. Is `wpa3-enterprise` meant to be the **192-bit** mode (built), or the 128-bit WPA3-Enterprise?
2. Does the RADIUS server certificate chain to a CA that is part of the client chain? If not, a separate `server CA`
   characteristic is needed (R30).
3. Is an identity acceptable as an extra required field?
4. Is a 1000-iteration lower bound for PBKDF2 right? A higher bound is stronger at rest and slower at every association.
5. **The key store** ([KEY-PROTECTION.md](KEY-PROTECTION.md#8-options-and-the-decisions-that-are-yours)): accept `hw-sealed` (an eFuse-rooted KEK that any code on the device can derive, the key plain in RAM while Wi-Fi runs), keep enterprise Wi-Fi unavailable on the ESP32-C6, or change the SoC?

## 10. Sources (read 2026-12-14 unless stated)

- `esp-radio` 0.17 `EapClientConfig` (the 0.17 type; the 1.0 release candidate was not read in full): <https://docs.espressif.com/projects/rust/esp-radio/0.17.0/esp32c6/esp_radio/wifi/struct.EapClientConfig.html>
- esp-hal examples, `wifi/embassy_dhcp` (personal mode configuration): <https://github.com/esp-rs/esp-hal/tree/main/examples>
- ESP-IDF Wi-Fi enterprise example and its description of WPA2-, WPA3- and WPA3-192-bit Enterprise (PMF mandatory, CA validation required, GCMP256/CCMP256, BIP256, EC certificates, NSA Suite-B ciphers), read 2026-12-11 for 0.8.0; the behaviour is the Wi-Fi stack's, the API names are not the same under `esp-radio`
- RFC 7468 (PEM), RFC 5280 (X.509), RFC 5208 / RFC 8018 (PKCS#8, PBES2, PBKDF2): the formats the validators follow
- Key store evidence and options: [KEY-PROTECTION.md](KEY-PROTECTION.md#2-why-the-key-cannot-live-in-hardware-still-true-on-2026-12-14)
