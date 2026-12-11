# Enterprise Wi-Fi (WPA2-Enterprise and WPA3-Enterprise 192-bit, EAP-TLS)

Added in 0.6.0 at the request: *"the user can also request wpa2-enterprise or wpa3-enterprise when connecting by
Bluetooth the first time; load the P-384 PEM chain, a P-384 PKCS#8 PEM key and the PKCS#8 passphrase once; any change
needs a reset."* Everything below is the interpretation that was built. **None of it has been compiled or run on
hardware**; what is assumed or unverified is listed in [section 8](#8-assumptions-and-what-is-not-verified).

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
credentials can only change after a physical factory reset ([OPERATIONS.md](OPERATIONS.md#factory-reset-the-only-way-to-change-a-locked-device)).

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

A higher `-iter` is stronger at rest but slows every association: the supplicant decrypts the key each time
([section 8](#8-assumptions-and-what-is-not-verified)).

### 2.3 Check them before the upload (do not skip this)

The device is write-once. After the commit, **a wrong passphrase or a key that does not belong to the leaf certificate
can only be fixed with a factory reset**, and the device cannot detect either (it does not decrypt the key; R27).
`scripts/check_enterprise_credentials.py` applies the device's rules rule for rule and adds the two checks the device
cannot make:

```bash
pip install cryptography                     # for the cryptographic part
export KEY_PASSPHRASE='...'                  # or you are prompted; never put it on the command line
python3 scripts/check_enterprise_credentials.py --chain chain.pem --key key.p8.pem \
    --identity device-0001@example.test --chunk-size 200
```

`PASS` means: the device will accept the files, every certificate is validly signed by the next one and is within its
validity period today, the passphrase decrypts the key, it is an EC P-384 key, and it **belongs to the first
certificate**. The script never prints the key or the passphrase.

## 3. Uploading over Bluetooth

Follow [OPERATIONS.md](OPERATIONS.md#first-use-provisioning-procedure); the enterprise-specific part is this.

1. Pair as usual (passkey on the serial console).
2. Write the SSID, then the mode `wpa3-enterprise` (or `wpa2-enterprise`). **Write the mode before the credentials**:
   until then the device treats the credentials as a mix with the default personal mode and the status says so.
3. Write the identity.
4. Write the **chain** to `enterprise_chain` in chunks and the **key** to `enterprise_key` in chunks. Every write
   is *appended*; each write is at most 512 bytes of printable ASCII or white space (use your client's maximum, never
   more); you may split anywhere. An **empty write clears** the value so you can start that value again.
5. Write the passphrase to `enterprise_key_passphrase` and the telemetry URL.
6. Read the status. It must say `unprovisioned:ready`. Anything else says what is wrong
   ([section 5](#5-what-the-status-and-the-errors-tell-you)).
7. Write `commit`. The device validates everything, stores it, reads it back, and locks.

If the connection drops before the commit, everything staged is discarded (this was already so) and you start again.
A write that your client repeated after a timeout appends a chunk twice; the commit catches it (`pem-format` or
`chain-invalid`), you clear that value with an empty write and upload it again.

Do not use a Wi-Fi passphrase in an enterprise mode: staging `wifi_password` with an enterprise mode, or enterprise
material with a personal mode, is refused as `credential-mix`.

## 4. What the device does with them

On the first service cycle after the lock the firmware starts the station like this (`firmware::start_wifi`,
`platform::enterprise_*`):

| Step | What |
|------|------|
| 1 | station configuration with the SSID; `WPA2Enterprise` as the minimum (the Rust wrapper has no WPA3-Enterprise value); for `wpa3-enterprise` additionally protected management frames **required** |
| 2 | `esp_eap_client_set_identity` with the identity |
| 3 | `esp_eap_client_set_ca_cert` with **every certificate after the leaf**: these are the trust anchors for the RADIUS server's certificate |
| 4 | `esp_eap_client_set_certificate_and_key` with the **whole chain** as the client certificate, the encrypted key and its passphrase |
| 5 | `esp_eap_client_set_suiteb_192bit_certification(true)` for `wpa3-enterprise` |
| 6 | `esp_wifi_sta_enterprise_enable`, then the station starts and associates with the existing back-off |

The buffers are copied into memory that is never freed: the supplicant keeps pointers, not data. The credentials cannot
change before the next factory reset, which restarts the chip.

## 5. What the status and the errors tell you

`unprovisioned:missing:<fields>` uses these names: `ssid`, `identity`, `chain`, `key`, `keypass`, `url` (an enterprise mode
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
| `key-invalid` | 152 | not exactly one `ENCRYPTED PRIVATE KEY` block (unencrypted and legacy keys are refused) |
| `key-protection` | 153 | not PBES2 / PBKDF2 with HMAC-SHA-384 or -512 / AES-256-CBC, or fewer than 1000 iterations |
| `keypass-invalid` | 154 | passphrase not 8 to 128 printable ASCII characters |
| `credential-mix` | 155 | a Wi-Fi passphrase with an enterprise mode, or enterprise material with a personal mode |

The full ATT table is in [OPERATIONS.md](OPERATIONS.md#status-values-and-att-error-codes-ble-contract-400).

## 6. Design decisions

| Decision | Reason |
|----------|--------|
| Same stage, commit, lock lifecycle | no new way to change a deployed device (STPA UCA-2.1); credentials follow the rules of every other setting |
| Chain and key uploaded as appended chunks | an attribute holds at most 512 bytes; a three-certificate P-384 chain is about 2.4 KB |
| Whole chain validated only at the commit | a partial upload cannot be judged; the status shows the verdict as soon as the data is complete |
| Strict PEM and base64; no legacy encrypted-PEM headers | less parser surface (CWE-20) and nothing to be lenient about: the files are produced once by a tool |
| Own minimal DER reader instead of a crypto or X.509 crate | no new dependency (the lock file stays as it is), the code only answers "which algorithms", never panics, and is unit-tested with real OpenSSL output and truncation and corruption sweeps |
| At least two certificates; the issuers are the trust anchors | a client that does not validate the RADIUS server is open to a rogue access point; WPA3-Enterprise requires CA validation. Assumption that the server certificate was issued by a CA in the client chain: R30 |
| `wpa3-enterprise` = 192-bit | P-384 credentials, CNSA direction (section 1) |
| PBKDF2 with SHA-384 or SHA-512 and AES-256-CBC required | CNSA-style protection of the key in transit and at rest; refusal is explicit and named |
| Blobs for the chain and key in NVS, read through heap buffers | NVS strings are limited to 4000 bytes; the commit runs on the 6 KiB NimBLE host stack, which cannot hold kilobyte arrays |
| Unsafe supplicant calls only in `platform.rs` | the existing rule; the validator fails if `firmware.rs` calls them directly |

## 7. What it does not protect

| Topic | Statement |
|-------|-----------|
| BLE link | The private key and its passphrase cross a BLE link protected with P-256 and AES-128 (CNSA gap G2, risk R16). The AES-256 envelope protects the key on the wire, but the passphrase travels the same link. Provision in a controlled place; an application-layer secure channel would close it. |
| Flash | The key and its passphrase are stored together in NVS in plaintext, so the PKCS#8 envelope gives **no** protection against flash readout (R29). Enable flash and NVS encryption for field use (XTS-AES-128 only on the ESP32-C6, gap G7). |
| Physical access | The factory reset still wipes the credentials by design (R14); it also destroys them. |
| Server certificate validity period | The device has no trusted time before the association, so an expired or not-yet-valid RADIUS certificate is probably accepted (R28). |
| Revocation | No CRL or OCSP. |

## 8. Assumptions and what is not verified

Not run: build, unit tests, hardware. In addition:

| Item | Status |
|------|--------|
| `esp_eap_client_*` and `esp_wifi_sta_enterprise_enable` signatures | taken from ESP-IDF documentation and the Rust `esp-idf-sys` docs (arguments: pointers, `int` lengths, a `bool` for Suite-B); the calling order follows the `wifi_enterprise` example; **not compiled** |
| Length convention for the key passphrase | the documentation says the buffers "should be zero-terminated" but gives no length rule for the passphrase; the code passes the length **without** the terminator and the PEM lengths **with** it. HAT-21 checks it (R31) |
| `ESP_WIFI_ENTERPRISE_SUPPORT`, `ESP_WIFI_GCMP_SUPPORT`, `ESP_WIFI_SUITE_B_192` Kconfig names | from memory, **not checked** against ESP-IDF v6.0.3; CI reports whether the generated `sdkconfig` has them (advisory) |
| Device mbedTLS decrypting PBES2 / PBKDF2-HMAC-SHA-384 / AES-256-CBC PKCS#8 keys | unverified (R31). If HAT-20 shows the supplicant cannot read a key that the pre-flight tool accepts, the protection policy has to change |
| WPA3-Enterprise through `WPA2Enterprise` + PMF required + Suite-B | the wrapper has no WPA3-Enterprise authmode; whether this refuses a WPA2-Enterprise access point is checked by HAT-21 |
| Time and CPU | software P-384 handshakes can starve the idle task; `CONFIG_ESP_TASK_WDT_TIMEOUT_S` is raised to 20 s; the handshake time and the free heap next to the BLE stack are measured by HAT-20 and HAT-24 |
| Issuer name comparison by bytes | RFC 5280 requires equal encodings for the usual case; a chain whose issuer and subject names are encoded differently would be refused as `chain-order` |
| CA flags, key usage, extended key usage | not checked on the device; the pre-flight tool verifies the signatures but not the CA flags either |

## 9. Questions for the owner

1. Is `wpa3-enterprise` meant to be the **192-bit** mode (built), or the 128-bit WPA3-Enterprise?
2. Does the RADIUS server certificate chain to a CA that is part of the client chain? If not, a separate `server CA`
   characteristic is needed (R30).
3. Is an identity acceptable as an extra required field?
4. Is a 1000-iteration lower bound for PBKDF2 right? A higher bound is stronger at rest and slower at every association.

## 10. Sources (read 2026-12-11)

- ESP-IDF `esp_eap_client_set_certificate_and_key` (zero-terminated buffers, pointers only, key limited to 1 to 4096
  bytes): <https://sourcevu.sysprogs.com/espressif/esp-idf/symbols/esp_eap_client_set_certificate_and_key>
- ESP-IDF `esp_eap_client_set_ca_cert` ("passed through a global pointer"): <https://sourcevu.sysprogs.com/espressif/esp-idf/symbols/esp_eap_client_set_ca_cert>
- ESP-IDF `esp_eap_client.h` function list including `esp_wifi_sta_enterprise_enable` and `esp_eap_client_set_suiteb_192bit_certification`:
  <https://github.com/espressif/esp-idf/blob/master/components/wpa_supplicant/esp_supplicant/include/esp_eap_client.h>
- ESP-IDF `wifi_enterprise` example and its description of WPA2-, WPA3- and WPA3-192-bit Enterprise (PMF mandatory, CA
  validation required, GCMP256/CCMP256, BIP256, EC certificates, NSA Suite-B ciphers):
  <https://github.com/espressif/esp-idf/tree/master/examples/wifi/wifi_enterprise>
- ESP-IDF Wi-Fi security guide (PMF required flag; enterprise): <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-guides/wifi-security.html>
- ESP-IDF 6.2 migration note: the older `esp_wifi_sta_wpa2_ent_*` names are removed in favour of `esp_eap_client_*` and
  `esp_wifi_sta_enterprise_enable`: <https://docs.espressif.com/projects/esp-idf/en/latest/migration-guides/release-6.x/6.2/wifi.html>
- Rust `embedded-svc` `AuthMethod` (no WPA3-Enterprise variant): <https://docs.rs/embedded-svc/latest/embedded_svc/wifi/enum.AuthMethod.html>
- NVS limits (strings 4000 bytes, blobs up to about 508 000 bytes): <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/api-reference/storage/nvs_flash.html>
- `embuild` `espidf` feature gate (the 0.5.0 host build error): <https://docs.rs/embuild/latest/embuild/espidf/index.html>
- RFC 7468 (PEM), RFC 5280 (X.509), RFC 5208 / RFC 8018 (PKCS#8, PBES2, PBKDF2): the formats the validators follow.
