# CNSA alignment

Facts below were checked on 2026-12-11 against the sources listed at the end. This document is an
engineering alignment statement, **not a certification, validation or compliance claim**: NSA's CNSA
algorithms are requirements for US National Security Systems, and CNSA also expects cryptographic
modules to be validated (NIAP/NSA), which this project does not claim. Here CNSA is used as a
*target* "where possible", as requested.

## What "CNSA 1.0 or better" means here

| Level | Algorithms (summary) | Use in this document |
|-------|----------------------|----------------------|
| CNSA 1.0 | AES-256; SHA-384; ECDH and ECDSA on P-384 only; RSA and DH at 3072 bits or more; TLS profile in RFC 9151 (TLS 1.2 and 1.3) | **The floor.** Every cryptographic choice is compared with it. |
| CNSA 2.0 ("better") | AES-256; SHA-384 or SHA-512; ML-KEM-1024 (key establishment); ML-DSA-87 (signatures); LMS or XMSS for software and firmware signing | **Adopted where the platform has it.** On the ESP32-C6 and ESP-IDF 6.0.3 nothing from the post-quantum list was found to be available, so it appears only in the gap register. |

NSA's published timeline treats CNSA 1.0 as in active use until about 2030/2031 and phases CNSA 2.0 in through
2031 (software/firmware signing first). Dates change; check the NSA page before planning.

## Result in one table

| Interface | What the firmware does | CNSA 1.0 status |
|-----------|-----------------------|-----------------|
| Wi-Fi, `wpa3` mode (default) | WPA3-Personal (SAE), protected management frames, minimum-security threshold = WPA3 | **Not CNSA.** Stronger than WPA2, but data protection is still 128-bit CCMP and SAE is normally run with a P-256 group (which groups ESP-IDF offers was not verified). |
| Wi-Fi, `wpa2` mode (explicit choice) | WPA2-Personal threshold | **Not CNSA.** Compatibility mode only. |
| Wi-Fi, WPA3-Enterprise 192-bit (`wpa3-enterprise`) | EAP-TLS with a P-384 / ECDSA-SHA-384 chain and an AES-256 / PBKDF2-SHA-384 protected key; Suite-B certification; protected management frames required (built in 0.6.0, **never run on hardware**) | **The only CNSA-aligned Wi-Fi mode**, and it is now selectable at first use. The BLE link that carries the credentials is not CNSA (G2), and flash is not AES-256 (G7); see G1 and [ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md). |
| BLE provisioning | LE Secure Connections, MITM, **no bonding**, random passkey, lock-out after repeated failures, write-once, advertising only while unprovisioned | **Not CNSA** (P-256 key agreement, 128-bit AES). Exposure is minimised instead; see G2. |
| TLS to the collector | HTTPS only; TLS 1.2 and 1.3; ChaCha20-Poly1305, DTLS and renegotiation disabled where the symbols exist; certificate validation against a bundle | **Partly.** Suite and curve enforcement is the collector's job; see G3, G4 and HAT-5. |
| Build artifact hashes | SHA-384 (`SHA384SUMS`) plus SHA-256 for convenience | **Yes.** |
| Secure Boot v2 | not enabled by default; documented | RSA-3072 meets the CNSA 1.0 size; ECDSA-256 does not; see G6. |
| Flash and NVS encryption | not enabled by default; documented | **Cannot meet AES-256 on ESP32-C6** (XTS-AES-128); see G7. |

## Wi-Fi: choosing WPA3 or WPA2

The mode is chosen once, at first use (characteristic `wifi_mode`, values `wpa3` or `wpa2`), and is locked with
the rest of the configuration. If nothing is written, the mode is `wpa3`.

| Mode | Station threshold | Raw 64-digit key | Intended use |
|------|-------------------|------------------|--------------|
| `wpa3` (default) | WPA3-Personal: an access point offering only WPA2 is **not** joined | rejected (SAE takes a password) | every new deployment |
| `wpa2` | WPA2-Personal | accepted | access points that cannot do SAE |

Notes:
- The threshold is a minimum. A transition-mode access point (WPA2 and WPA3) is expected to be joined with WPA3,
  but which key management is actually negotiated was not verified; confirm it with HAT-10.
- ESP-IDF supports PMF as optional or required per configuration, and the WPA3-Personal mode relies on it; the
  firmware does not set the PMF flags itself (it uses the defaults of the Rust bindings, which were not
  inspected). HAT-10 shows whether a station without PMF can connect.
- Passphrase policy is the same in both modes (8 to 63 printable ASCII characters). Long random passphrases matter
  more than the mode against offline guessing in WPA2; SAE removes the offline attack.
- Neither mode is CNSA. If CNSA alignment of the radio link is a requirement, the supported route is WPA3-Enterprise
  192-bit (G1), not a stronger personal passphrase.

## Algorithm inventory

| Use | Algorithm | Where decided | CNSA 1.0 |
|-----|-----------|---------------|----------|
| EAP-TLS handshake and client authentication (`wpa2-enterprise`, `wpa3-enterprise`) | P-384 ECDSA / SHA-384 certificates (enforced at the commit); Suite-B ciphers in `wpa3-enterprise` | the supplicant (mbedTLS) | yes in `wpa3-enterprise` if HAT-20 / HAT-21 confirm; the Wi-Fi data cipher is GCMP-256 there and CCMP-128 in `wpa2-enterprise` |
| Private key at rest and on the wire | PKCS#8, PBES2, PBKDF2-HMAC-SHA-384 or -512, AES-256-CBC (enforced at the commit) | PBKDF2 / AES in the file; NVS stores it with its passphrase | the envelope yes; **no protection at rest** without flash encryption (R29, G7) |
| BLE pairing key agreement | ECDH P-256 (LE Secure Connections) | NimBLE | no |
| BLE link encryption | AES-128 CCM | Bluetooth specification | no |
| Wi-Fi WPA3-Personal | SAE; CCMP-128 | ESP-IDF Wi-Fi stack | no |
| Wi-Fi WPA2-Personal | PBKDF2-HMAC-SHA1; CCMP-128 | ESP-IDF Wi-Fi stack | no |
| TLS key agreement and bulk cipher | negotiated: the collector's policy decides | Mbed TLS 4 + collector | yes **if** the collector allows only the three suites below |
| TLS certificate trust | default full bundle (public CAs, mixed key types) | `sdkconfig.defaults` | no; use a custom bundle (G4) |
| Artifact integrity | SHA-384 | CI | yes |
| Dependency integrity | SHA-256 (Cargo lock file format) | Cargo | no (not under project control) |
| Stored secrets | plaintext in NVS unless flash encryption is enabled | NVS | no (G7) |
| Pairing passkey | hardware RNG (`esp_random`) | ESP-IDF | RNG validation not claimed |

## TLS policy for the collector (RFC 9151 profile)

Per RFC 9151, a CNSA TLS endpoint negotiates TLS 1.3 with `TLS_AES_256_GCM_SHA384`, or TLS 1.2 with
ECDHE and AES-256-GCM/SHA-384, uses P-384 for key agreement and signatures, and RSA of at least 3072 bits where
RSA is used. This repository records the collector requirement in
[`contracts/http-telemetry-contract.json`](../contracts/http-telemetry-contract.json) (`collectorTlsPolicy`):

| Setting | Required on the collector |
|---------|---------------------------|
| Protocol versions | TLS 1.3 and TLS 1.2 |
| Cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` |
| Key exchange group | `secp384r1` |
| Server certificate | ECDSA P-384, or RSA of at least 3072 bits, signed with SHA-384 |
| Not allowed | CBC, DHE, RSA key transport, AES-128, ChaCha20-Poly1305, TLS 1.1 or older |

This matches the server-side hardening already used on your Windows servers (no CBC, DHE, AES-128 or ChaCha20).
RFC 9151 also permits finite-field DHE at 3072 or 4096 bits; it is excluded here on purpose, by your policy.
RFC 9151 was consulted through its table of contents and the NSA/Wikipedia summaries, not re-read clause by clause.

What the device does about it:
- Disables ChaCha20-Poly1305, DTLS and renegotiation (if the symbol exists in the ESP-IDF in use; CI reports which
  ones were present) and enables TLS 1.2 and 1.3 only.
- ESP-IDF 6.0 moved to Mbed TLS 4, which removed finite-field DHE, RSA key exchange without forward secrecy and
  static ECDH from TLS 1.2, so those are already absent.
- It **cannot pin the cipher suites itself** with the client API the firmware uses. `esp_http_client_config_t`
  in ESP-IDF has a `ciphersuites_list` field, but the Rust wrapper's `Configuration` was not found to expose it
  (not verified in the wrapper source). Using it means writing the HTTPS client against the raw ESP-IDF
  structures (G3). Until then the collector enforces the policy and HAT-5 proves what was negotiated.

## Gap register

| ID | Area | CNSA requirement | This project | Why / evidence | Closing path |
|----|------|------------------|--------------|----------------|--------------|
| G1 | Wi-Fi | WPA3-Enterprise 192-bit (AES-256 GCMP, SHA-384, P-384 / RSA-3072 certificates) | **built, unverified**: `wpa3-enterprise` (EAP-TLS, P-384 chain, SHA-384 signatures, Suite-B certification, PMF required) | The ESP-IDF API exists on the ESP32-C6 (documented, not run); remaining: confirm on hardware that no WPA2-Enterprise access point is accepted (HAT-21), that the supplicant reads a PBES2 / SHA-384 / AES-256 key (HAT-20, R31), and that the server certificate validity can be enforced (R28) | HAT-20, HAT-21, HAT-24; WPA3-Enterprise 192-bit needs an access point that offers it |
| G2 | BLE | AES-256, P-384 | P-256 / AES-128 in the Bluetooth specification | Cannot be changed by firmware | Application-layer encryption of the passphrase (ECDH P-384 + AES-256-GCM) over the characteristic, or provision over a wired channel |
| G3 | TLS client | pin AES-256-GCM / SHA-384 / P-384 on the client | not pinned on the device | `ciphersuites_list` exists in ESP-IDF but is not exposed by the wrapper used | Raw ESP-IDF HTTPS client, or wait for wrapper support; until then collector policy plus HAT-5 |
| G4 | TLS trust | P-384 / RSA-3072+ chains | default full public-CA bundle | A private CA with a custom bundle is a site decision | `CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE` with only your P-384 CA |
| G5 | TLS to a P-256-only server | P-384 only | a server that offers only P-256 would be accepted by the client | Same as G3 | Same as G3 |
| G6 | Secure Boot | RSA of 3072 bits or more, or P-384 | ESP32-C6 offers RSA-3072 or ECDSA-256 | ESP-IDF Secure Boot v2 documents RSA-3072 and ECDSA-256 for ESP32-C6; the internal hash and key-digest algorithms were not verified | Choose RSA-3072 (CNSA 1.0 size); decide on eFuse burn |
| G7 | Flash and NVS encryption | AES-256 | ESP32-C6 supports XTS-AES-128 only | ESP-IDF documents `XTS_AES_128_KEY` as the only key purpose; some other ESP32 chips support XTS-AES-256 | Different SoC, or accept the gap for the data stored (the Wi-Fi passphrase) and use WPA3-Enterprise instead of a stored password |
| G8 | Time | authenticated time | SNTP without authentication | NTS is not part of the client used | Internal NTP with network controls, or NTS if a client becomes available |
| G9 | Module validation | NIAP/NSA-validated cryptographic modules | Mbed TLS in ESP-IDF, no validation claimed | Out of scope for a demo | Choose a validated module or accept for non-NSS use |
| G10 | CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS firmware signing | none | Not found in the ESP32-C6 hardware or ESP-IDF documentation read; not otherwise verified | Track ESP-IDF and chip roadmap; Secure Boot with RSA-3072 is the interim signing choice |
| G11 | RNG | validated DRBG | hardware RNG, not validated | Out of scope | Same as G9 |

## Evidence to collect

| Check | Test | What shows alignment |
|-------|------|----------------------|
| Negotiated suite and curve | HAT-5 | Packet capture: TLS 1.3 + `TLS_AES_256_GCM_SHA384`, or TLS 1.2 + ECDHE AES-256-GCM-SHA384; group secp384r1 |
| Downgrade resistance | HAT-5 (collector offering AES-128 only) | the handshake fails |
| WPA3 threshold | HAT-10 | a WPA2-only access point is not joined in `wpa3` mode |
| Hash of the artifact | `sha384sum -c SHA384SUMS` | all files OK |
| sdkconfig | CI log | which TLS symbols were present and off, and which did not exist |

## Sources

- NSA, Commercial National Security Algorithm Suite: <https://www.nsa.gov/Resources/CNSA-Suite/>
- CNSA 1.0 parameters (summary): <https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite>
- RFC 9151, CNSA profile for TLS and DTLS 1.2 and 1.3: <https://www.rfc-editor.org/rfc/rfc9151.html>
- NSA, CNSA 2.0 advisory and FAQ: <https://media.defense.gov/2025/May/30/2003728741/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS.PDF>
- ESP-IDF Secure Boot v2 (ESP32-C6): <https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/security/secure-boot-v2.html>
- ESP-IDF Flash Encryption (ESP32-C6): <https://documentation.espressif.com/projects/esp-idf/en/latest/esp32c6/security/flash-encryption.html>
- Espressif developer portal, supported key types per SoC: <https://developer.espressif.com/blog/flash-encryption-and-secure-boot/>
- ESP-IDF Wi-Fi Security (PMF): <https://docs.espressif.com/projects/esp-idf/en/latest/esp32/api-guides/wifi-security.html>
- ESP-IDF Wi-Fi Enterprise example (WPA3-Enterprise 192-bit): <https://github.com/espressif/esp-idf/tree/master/examples/wifi/wifi_enterprise>
- ESP-IDF 6.0 migration, Mbed TLS 4: <https://docs.espressif.com/projects/esp-idf/en/v6.0/esp32/migration-guides/release-6.x/6.0/security.html>
- ESP HTTP client example (`ciphersuites_list`): <https://github.com/espressif/esp-idf/tree/master/examples/protocols/esp_http_client>
- esptool boot mode selection (GPIO9): <https://docs.espressif.com/projects/esptool/en/latest/esp32c6/advanced-topics/boot-mode-selection.html>
