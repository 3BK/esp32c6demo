# CNSA alignment

The CNSA facts below were checked on 2026-12-11 for 0.8.0 against the sources listed at the end and were **not
re-read** for 0.9.0; the platform facts that changed in 0.9.0 (the HMAC peripheral, `mbedtls-rs`, `esp-radio`) come
from the sources of [BUILD-AND-TEST.md](BUILD-AND-TEST.md#sources-read-14-dec-2026) and from the code, and are marked
where they could not be verified. This document is an engineering alignment statement, **not a certification,
validation or compliance claim**: NSA's CNSA algorithms are requirements for US National Security Systems, and
CNSA also expects cryptographic modules to be validated (NIAP/NSA), which this project does not claim. Here CNSA
is used as a *target* "where possible", as requested.

## What "CNSA 1.0 or better" means here

| Level | Algorithms (summary) | Use in this document |
|-------|----------------------|----------------------|
| CNSA 1.0 | AES-256; SHA-384; ECDH and ECDSA on P-384 only; RSA and DH at 3072 bits or more; TLS profile in RFC 9151 (TLS 1.2 and 1.3) | **The floor.** Every cryptographic choice is compared with it. |
| CNSA 2.0 ("better") | AES-256; SHA-384 or SHA-512; ML-KEM-1024 (key establishment); ML-DSA-87 (signatures); LMS or XMSS for software and firmware signing | **Adopted where the platform has it.** On the ESP32-C6 nothing from the post-quantum list was found in the hardware or in `esp-hal`, so it appears only in the gap register. |

NSA's published timeline treats CNSA 1.0 as in active use until about 2030/2031 and phases CNSA 2.0 in through
2031 (software/firmware signing first). Dates change; check the NSA page before planning.

## Result in one table

| Interface | What the firmware does | CNSA 1.0 status |
|-----------|------------------------|-----------------|
| Wi-Fi, `wpa3` mode (default) | WPA3-Personal (SAE), minimum-security threshold = WPA3 | **Not CNSA.** Stronger than WPA2, but data protection is still 128-bit CCMP and SAE is normally run with a P-256 group (which groups the `esp-radio` driver offers was not verified). |
| Wi-Fi, `wpa2` mode (explicit choice) | WPA2-Personal threshold | **Not CNSA.** Compatibility mode only. |
| Wi-Fi, WPA3-Enterprise 192-bit (`wpa3-enterprise`) | EAP-TLS with a P-384 / ECDSA-SHA-384 chain and an AES-256 / PBKDF2-SHA-384 protected key; protected management frames required (built, **never run on hardware**; the `esp-radio` configuration names are guesses, R45) | **The only CNSA-aligned Wi-Fi mode**, selectable at first use. The BLE link that carries the credentials is not CNSA (G2), and flash is not AES-256 (G7); see G1 and [ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md). |
| BLE provisioning | LE Secure Connections, MITM, **no bonding**, random passkey, lock-out after repeated failures, write-once, advertising only while unprovisioned | **Not CNSA** (P-256 key agreement, 128-bit AES). Exposure is minimised instead; see G2. |
| TLS to the collector | HTTPS only; `mbedtls-rs` (Mbed TLS 3.x); certificate validation against the one CA in `certs/collector-ca.pem`; the session waits for SNTP | **Partly.** Suite and curve enforcement is the collector's job; the certificate date check is **not enabled** (R44); see G3, G4 and HAT-5. |
| Enterprise key at rest | AES-256-GCM under a KEK from `HMAC-SHA-256(eFuse key, label \|\| handle)` | AES-256-GCM is CNSA-compatible; the KEK derivation is **SHA-256, not SHA-384** (G12). |
| Build artifact hashes | SHA-384 (`SHA384SUMS`) plus SHA-256 for convenience | **Yes.** |
| Secure Boot v2 | not enabled by default; documented | RSA-3072 meets the CNSA 1.0 size; ECDSA-256 does not; see G6. |
| Flash encryption | not enabled by default; XTS-AES-128 only on the ESP32-C6 | **Cannot meet AES-256 on ESP32-C6**; see G7 and [KEY-PROTECTION.md](KEY-PROTECTION.md). The enterprise key does not depend on it: it is AES-256-GCM sealed before it reaches flash. |

## Wi-Fi: choosing WPA3 or WPA2

The mode is chosen once, at first use (characteristic `wifi_mode`, values `wpa3` or `wpa2`, or an enterprise mode),
and is locked with the rest of the configuration. If nothing is written, the mode is `wpa3`.

| Mode | Station threshold | Raw 64-digit key | Intended use |
|------|-------------------|------------------|--------------|
| `wpa3` (default) | WPA3-Personal: an access point offering only WPA2 is **not** joined | rejected (SAE takes a password) | every new deployment |
| `wpa2` | WPA2-Personal | accepted | access points that cannot do SAE |

Notes:

- The threshold is a minimum. A transition-mode access point (WPA2 and WPA3) is expected to be joined with WPA3,
  but which key management is actually negotiated was not verified; confirm it with HAT-10.
- Protected management frames are optional or required per `esp-radio` configuration; the firmware's
  configuration names were not all verified (R45). HAT-10 shows whether a station without PMF can connect.
- Passphrase policy is the same in both modes (8 to 63 printable ASCII characters). Long random passphrases matter
  more than the mode against offline guessing in WPA2; SAE removes the offline attack.
- Neither mode is CNSA. If CNSA alignment of the radio link is a requirement, the supported route is WPA3-Enterprise
  192-bit (G1), not a stronger personal passphrase.

## Algorithm inventory

| Use | Algorithm | Where decided | CNSA 1.0 |
|-----|-----------|---------------|----------|
| EAP-TLS handshake and client authentication (`wpa2-enterprise`, `wpa3-enterprise`) | P-384 ECDSA / SHA-384 certificates (enforced at the commit); Suite-B ciphers in `wpa3-enterprise` | the radio driver (`esp-radio`) | yes in `wpa3-enterprise` if HAT-20 / HAT-21 confirm; the Wi-Fi data cipher is GCMP-256 there and CCMP-128 in `wpa2-enterprise` |
| Private key on the wire (the upload) | PKCS#8, PBES2, PBKDF2-HMAC-SHA-384 or -512, AES-256-CBC (enforced at the commit) | PBKDF2 / AES in the file, decrypted by the device in software (`pbes2.rs`), in slices | the envelope yes (CBC is not an AEAD, and the BLE link and the passphrase are weaker: G2) |
| Private key at rest | the DER sealed with **AES-256-GCM** (RustCrypto `aes-gcm`), 96-bit IV (fresh, once per KEK) | `hmac_vault.rs` | AES-256-GCM is CNSA-compatible; the KEK is derived by **HMAC-SHA-256** (G12); the vault is unverified on hardware (R39) |
| KEK derivation | `HMAC-SHA-256(eFuse key, "E6KV-KEK-v1" \|\| handle)` in the HMAC peripheral | the HMAC peripheral | **no: SHA-256** (G12) |
| BLE pairing key agreement | ECDH P-256 (LE Secure Connections) | `trouble-host` / the controller | no |
| BLE link encryption | AES-128 CCM | Bluetooth specification | no |
| Wi-Fi WPA3-Personal | SAE; CCMP-128 | the radio driver | no |
| Wi-Fi WPA2-Personal | PBKDF2-HMAC-SHA1; CCMP-128 | the radio driver | no |
| TLS key agreement and bulk cipher | negotiated: the collector's policy decides; the suites compiled into `mbedtls-rs` were not inspected | Mbed TLS 3.x + collector | yes **if** the collector allows only the three suites below |
| TLS certificate trust | one CA, compiled in from `certs/collector-ca.pem` | `fw/https.rs` | yes if that CA is P-384 (closes G4); the placeholder refuses every session |
| Artifact integrity | SHA-384 | CI | yes |
| Dependency integrity | SHA-256 (Cargo lock file format) | Cargo | no (not under project control) |
| Stored secrets | the personal Wi-Fi passphrase is plaintext flash unless flash encryption is on; an enterprise private key is stored only as an AES-256-GCM ciphertext and is **refused** unless the device has a working vault | the configuration store and the handle sector | personal passphrase: no (G7); enterprise key: see the rows above |
| Configuration integrity | CRC-32 (error detection, not a security control) | `kvstore.rs` | n/a: a CRC does not authenticate; physical access can rewrite a slot with a valid CRC (R14) |
| Pairing passkey | the BLE host's generator | `trouble-host` | RNG validation not claimed |
| SNTP | unauthenticated UDP | `fw/telemetry.rs` | no (G8) |

## TLS policy for the collector (RFC 9151 profile)

Per RFC 9151, a CNSA TLS endpoint negotiates TLS 1.3 with `TLS_AES_256_GCM_SHA384`, or TLS 1.2 with ECDHE and
AES-256-GCM/SHA-384, uses P-384 for key agreement and signatures, and RSA of at least 3072 bits where RSA is used.
This repository records the collector requirement in
[`contracts/http-telemetry-contract.json`](../contracts/http-telemetry-contract.json) (`collectorTlsPolicy`):

| Setting | Required on the collector |
|---------|---------------------------|
| Protocol versions | TLS 1.3 and TLS 1.2 |
| Cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` |
| Key exchange group | secp384r1 |
| Server certificate | ECDSA P-384, or RSA of at least 3072 bits, signed with SHA-384 |
| Not allowed | CBC, DHE, RSA key transport, AES-128, ChaCha20-Poly1305, TLS 1.1 or older |

This matches the server-side hardening already used on your Windows servers (no CBC, DHE, AES-128 or ChaCha20).
RFC 9151 also permits finite-field DHE at 3072 or 4096 bits; it is excluded here on purpose, by your policy.
RFC 9151 was consulted through its table of contents and the NSA/Wikipedia summaries, not re-read clause by clause.

What the device does about it:

- It gates the session on a set clock and on the single compiled-in CA. It requires certificate validation and a
  server-name check, with TLS 1.2 as the minimum (the configuration in `fw/https.rs` is modelled on the examples
  of `mbedtls-rs`, **unverified**).
- It **cannot pin the cipher suites itself** unless the `mbedtls-rs` session configuration allows it (not
  verified: G3). Until then the collector enforces the policy and HAT-5 proves what was negotiated.
- Which suites and which finite-field groups are compiled into the Mbed TLS 3.x of `mbedtls-rs` was **not
  inspected**. The statement of 0.8.0, that the C library had already removed DHE and static ECDH, does not carry
  over to this library, so the collector's refusal of DHE and CBC is the control, not the client.

## Gap register

| ID | Area | CNSA requirement | This project | Why / evidence | Closing path |
|----|------|------------------|--------------|----------------|--------------|
| G1 | Wi-Fi | WPA3-Enterprise 192-bit (AES-256 GCMP, SHA-384, P-384 / RSA-3072 certificates) | **built, unverified**: `wpa3-enterprise` (EAP-TLS, P-384 chain, SHA-384 signatures, protected management frames required) | the `esp-radio` EAP configuration names are guesses (R45); remaining: confirm on hardware that no WPA2-Enterprise access point is accepted (HAT-21), that the radio driver reads the key (HAT-20, R31), and that the server certificate validity can be enforced (R28) | HAT-20, HAT-21, HAT-24; WPA3-Enterprise 192-bit needs an access point that offers it |
| G2 | BLE | AES-256, P-384 | P-256 / AES-128 in the Bluetooth specification | Cannot be changed by firmware | Application-layer encryption of the passphrase (ECDH P-384 + AES-256-GCM) over the characteristic, or provision over a wired channel |
| G3 | TLS client | pin AES-256-GCM / SHA-384 / P-384 on the client | not pinned on the device | whether the `mbedtls-rs` session configuration can restrict suites and groups was not verified | read the `mbedtls-rs` documentation; until then collector policy plus HAT-5 |
| G4 | TLS trust | P-384 / RSA-3072+ chains | one CA, compiled in; the placeholder trusts nothing | a private CA is a site decision | replace `certs/collector-ca.pem` with your P-384 CA |
| G5 | TLS to a P-256-only server | P-384 only | a server that offers only P-256 would be accepted by the client | Same as G3 | Same as G3 |
| G6 | Secure Boot | RSA of 3072 bits or more, or P-384 | ESP32-C6 offers RSA-3072 or ECDSA-256 | documented for the ESP32-C6; how it is enabled for a bare-metal application behind the ESP-IDF second-stage bootloader was not verified | Choose RSA-3072 (CNSA 1.0 size); decide on eFuse burn |
| G7 | Flash encryption | AES-256 | ESP32-C6 supports XTS-AES-128 only | ESP-IDF documents `XTS_AES_128_KEY` as the only key purpose; some other ESP32 chips support XTS-AES-256 | Different SoC, or accept the gap for the data stored (the Wi-Fi passphrase) and use WPA3-Enterprise instead of a stored password |
| G8 | Time | authenticated time | SNTP without authentication | NTS is not part of this firmware | Internal NTP with network controls, or NTS if a client becomes available (R41) |
| G9 | Module validation | NIAP/NSA-validated cryptographic modules | Mbed TLS (via `mbedtls-rs`), RustCrypto `aes-gcm`, the hand-written PBES2: no validation claimed | Out of scope for a demo | Choose a validated module or accept for non-NSS use |
| G10 | CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS firmware signing | none | Not found in the ESP32-C6 hardware or `esp-hal`; not otherwise verified | Track the chip and `esp-hal` roadmaps; Secure Boot with RSA-3072 is the interim signing choice |
| G11 | RNG | validated DRBG | hardware RNG, not validated | Out of scope | Same as G9 |
| G12 | Key derivation in the vault | SHA-384 | the HMAC peripheral computes **HMAC-SHA-256 only**, so the KEK is derived with SHA-256 | the peripheral offers no other hash; the eFuse key purpose `HMAC_UP` is tied to it | Accept for a demo; a chip or module with a SHA-384 key-derivation facility, or a TEE, would close it (KEY-PROTECTION.md section 8) |

## Evidence to collect

| Check | Test | What shows alignment |
|-------|------|----------------------|
| Negotiated suite and curve | HAT-5 | Packet capture: TLS 1.3 + `TLS_AES_256_GCM_SHA384`, or TLS 1.2 + ECDHE AES-256-GCM-SHA384; group secp384r1 |
| Downgrade resistance | HAT-5 (collector offering AES-128 only) | the handshake fails |
| Certificate dates | HAT-5 case (b) | an expired server certificate is refused (this **fails** until R44 is closed) |
| WPA3 threshold | HAT-10 | a WPA2-only access point is not joined in `wpa3` mode |
| Hash of the artifact | `sha384sum -c SHA384SUMS` | all files OK |
| Dependency set | CI log of the forbidden-dependency check and `cargo audit` | no ESP-IDF, FreeRTOS or NimBLE crate in the firmware graph; no known advisory |
| eFuse key | `espefuse summary` (HAT-30) | purpose `HMAC_UP`, read-protected, write-protected |

## Sources

- NSA, Commercial National Security Algorithm Suite (carried over from 0.8.0)
- CNSA 1.0 parameters (summary): <https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite>
- RFC 9151, CNSA profile for TLS and DTLS 1.2 and 1.3: <https://www.rfc-editor.org/rfc/rfc9151>
- NSA, CNSA 2.0 advisory and FAQ: <https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF>
- ESP-IDF Secure Boot v2 (ESP32-C6): <https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/security/secure-boot-v2.html>
- ESP-IDF Flash Encryption (ESP32-C6): <https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/security/flash-encryption.html>
- ESP32-C6 HMAC peripheral and the eFuse key purposes: <https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/api-reference/peripherals/hmac.html>
- `mbedtls-rs` README (the date check needs a wall clock): <https://github.com/esp-rs/mbedtls-rs/blob/main/mbedtls-rs/README.md>
- `esp-radio` Wi-Fi configuration (EAP): <https://docs.espressif.com/projects/rust/esp-radio/0.17.0/esp32c6/esp_radio/wifi/struct.EapClientConfig.html>
