# Security and compliance

## Scope and honesty statement

This is demo firmware. It does **not** store, process or transmit cardholder data and it implements **no
safety function**. The tables below are an engineering mapping of what the firmware and its pipeline do
against the frameworks you named. They are not an attestation, audit result or certification, and the
clause-level mapping to Ontario GO-ITS, CCCS and TSSA/CSA material should be confirmed by your standards
owner. Statuses are: **Implemented**, **Partial** (works but has a stated limit) and **Gap** (documented,
not implemented). Cryptographic strength against NSA's CNSA 1.0 and 2.0 is assessed separately in
[CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md), including the gap register G1 to G11. A systems-theoretic hazard analysis
(STAMP/STPA) of the provisioning, reset and build processes is in [STPA-ANALYSIS.md](STPA-ANALYSIS.md); the
threats below that came from it are marked *(STPA)*.

## Assets and trust boundaries

| Asset | Exposure |
|-------|----------|
| Wi-Fi passphrase and SSID | written over BLE once, stored in NVS, used by the Wi-Fi driver |
| Telemetry target (URL) | written over BLE once, stored in NVS, logged only as scheme and host, not readable over BLE |
| Telemetry data (device id, tick) | sent over HTTPS to the collector |
| Firmware image and build chain | built in GitHub Actions, flashed by operators |
| BLE pairing passkey | printed on the serial console |
| Provisioning lock (commit marker) | one NVS value; cleared only by a factory reset |
| Enterprise credentials (EAP-TLS) | an identity, a P-384 certificate chain, an encrypted PKCS#8 private key and its passphrase: written over BLE once, stored in NVS (the key and its passphrase together, plaintext unless flash encryption is on), held by the supplicant for every association; never readable over BLE, never logged |

Boundaries: BLE radio range (first use only), Wi-Fi/LAN, collector network, USB/UART, JTAG and the BOOT button
(physical access), CI/CD pipeline.

## Threats and controls

| ID | Threat | Control in 0.6.0 | Residual |
|----|--------|------------------|----------|
| T1 | Anyone in BLE range writes Wi-Fi settings or reads the URL (CWE-306, CWE-319) | LE Secure Connections with MITM protection, **no bonding**; `*_ENC` and `*_AUTHEN` on every characteristic and a link check in the tested profile; legacy pairing disabled; random passkey; configuration characteristics write-only; one connection at a time | passkey on the console only (R1); BLE crypto is not CNSA (G2) |
| T2 | A paired or compromised client **changes the configuration after deployment** (repoints telemetry, swaps the SSID) (CWE-284, CWE-345) | write-once: stage, one validated commit, then every write rejected; BLE advertising stops; lock is a persisted marker, reboot never unlocks | physical factory reset is possible by design (T10) |
| T3 | Malformed or oversized writes cause persistent boot failure or stop the main loop (CWE-20, CWE-400) | validation at stage, at commit and at load; 512-byte cap; invalid stored data gives `fault`, not a crash; errors never leave the main loop | none known |
| T4 | Telemetry sent in clear text or to an impersonated server (CWE-319, CWE-295) | HTTPS only by default; certificate bundle validation; 10 s timeout; collector TLS policy in the contract | trust set is the default bundle (R4, G4); suites not pinned on the device (G3); no client authentication (R5) |
| T5 | Expired or not-yet-valid certificates accepted because the clock is wrong (CWE-298) | SNTP; `CONFIG_MBEDTLS_HAVE_TIME_DATE=y`; HTTPS posts wait for time sync | SNTP is unauthenticated (G8) |
| T6 | Credentials leak through logs, URLs or artifacts (CWE-532, CWE-522, CWE-798) | redacting `Debug`, URL redaction, no credentials in URLs, no build-time credentials, no BLE read-back, Wi-Fi driver kept off NVS | console shows SSID and IP |
| T7 | Open or weak Wi-Fi, or a silent downgrade to a weaker mode (CWE-521, CWE-757) | passphrase required; mode `wpa3` by default with a WPA3 threshold (a WPA2-only access point is not joined); `wpa2` only by explicit choice; open networks only with `insecure-lab` | neither Personal mode is CNSA (G1); PMF flags not set by the firmware (see CNSA doc) |
| T8 | Physical access reads secrets from flash (CWE-312) | factory reset erases NVS; nothing else by default | R2: enable flash and NVS encryption for production (XTS-AES-128 only on ESP32-C6, G7) |
| T9 | Compromised dependency or tool in the build (supply chain) | `--locked`, pinned toolchain and tools, `cargo-audit`, Dependabot, SHA-384 checksums and build record | tags rather than SHAs for actions (R8) |
| T10 | Someone with physical access wipes or re-provisions a device | 10 s hold of a button that is reachable only at the device; the reset also destroys the old secrets; a new pairing needs the serial-console passkey; the old BLE bond is erased | physical access defeats the lock by design (R14); secure boot and a sealed enclosure raise the bar |
| T12 *(STPA)* | A party in range brute-forces the 6-digit passkey (CWE-307) | pairing lock-out: 5 failed sessions, then advertising stops for 60 s, doubling to 15 min, passkey rotated; counters reset by a secure pairing | whether NimBLE enforces the Security Manager's own repeated-attempts delay is unverified; the lock-out can be used to deny commissioning for a while (R19) |
| T13 *(STPA)* | A commit uses values staged by someone else earlier, or a stale authorisation survives (CWE-285, CWE-613) | staged values discarded when a connection starts or ends; no bonds, nothing persisted by the BLE stack | none known |
| T14 *(STPA)* | The owner cannot reset the device because it is busy, or a reset races a commit and leaves a half-configured device (CWE-362) | reset button sampled by its own 100 ms task; reset takes the commit lock, erases storage first, then wipes RAM and stops Wi-Fi | physical access defeats the lock by design (R14) |
| T15 *(STPA)* | Telemetry follows a redirect to cleartext or another host (CWE-601) | contract: the collector must not redirect | the client's behaviour is unverified; HAT-5 case (e) (R20) |
| T16 *(STPA)* | A client uploads credentials that weaken the link: P-256 or RSA keys, SHA-256 signatures, a key protected with AES-128 or HMAC-SHA-256 or not at all (CWE-326, CWE-327) | the commit refuses anything but P-384 / ECDSA-SHA-384 certificates and a PBES2 / PBKDF2-HMAC-SHA-384 or -512 / AES-256-CBC key, each with a named reason (REQ-ENT-001, REQ-ENT-002) | the device does not verify signatures; the pre-flight script does |
| T17 *(STPA)* | A malformed, duplicated or truncated chunked upload corrupts the credentials or crashes the parser (CWE-20, CWE-130) | strict PEM and base64, a bounded DER reader that never panics (truncation and byte-flip sweeps in the tests), whole-value validation at the commit, size caps, an empty write clears | none known |
| T18 *(STPA)* | The device associates with a rogue RADIUS server or access point (CWE-295, CWE-757) | at least one CA in the chain, always installed as trust anchor; WPA3-Enterprise 192-bit requires protected management frames and Suite-B; no WPA2-Enterprise downgrade expected (HAT-21) | server certificate validity period not enforced (R28); the trust anchors come from the client chain (R30); behaviour unverified (R31) |
| T19 *(STPA)* | The private key and its passphrase are read from flash or intercepted on the BLE link (CWE-312, CWE-319) | the key is encrypted (AES-256) and never readable over BLE; the passphrase is overwritten after use in RAM | both are stored together in NVS (R29); the BLE link is weaker than the credentials (R16, G2) |
| T20 *(STPA)* | A wrong passphrase or a key that does not match the certificate is committed and the device can never authenticate (availability, CWE-1284) | the pre-flight script checks both; the device shows `connecting` with the existing back-off; recovery is the factory reset | not detectable on the device (R27) |
| T11 | Lab-only insecure options reach a release | feature is off by default; CI builds default features; validator checks the release command | none known |

## Control mapping

| Topic | ISO/IEC 27001:2022 Annex A | NIST SP 800-53 r5 | PCI DSS 4.0.1 (by analogy) | CIS Controls v8 | Canadian / Ontario references | Implementation | Status |
|-------|---------------------------|-------------------|-----------------------------|-----------------|-------------------------------|----------------|--------|
| Device access control and authentication | A.5.15, A.8.5 | AC-3, AC-7, AC-18, IA-3, IA-5 | 8.3, 8.3.4 | 4, 6 | GO-ITS 25 (security) family | authenticated, encrypted, unbonded BLE; random passkey; lock-out after repeated failures; advertising only while unprovisioned | Partial |
| Configuration change control (runtime) | A.8.9, A.8.32 | CM-3, CM-5, CM-6 | 2.2.1, 6.5.1 | 4.1 | | write-once lock; physical factory reset | Implemented |
| Input validation | A.8.28 | SI-10, SI-11 | 6.2.4 | 16 | | `config.rs`, tests `req_prov_*` | Implemented |
| Secrets in logs and artifacts | A.8.12, A.8.15 | IA-5(7), SI-11 | 6.2.4 | 3, 16 | | redaction, write-only characteristics, no build-time secrets | Implemented |
| Transport security | A.8.24, A.8.20, A.8.21 | SC-8, SC-13, SC-23 | 4.2.1 | 3.10 | CCCS ITSP.40.062, ITSP.40.111; GO-ITS 25 | HTTPS, bundle validation, TLS 1.2/1.3, collector policy | Partial |
| Cryptographic standards | A.8.24 | SC-12, SC-13 | 3.6, 4.2.1 | 3.10 | CCCS ITSP.40.111 | [CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md) | Partial |
| Time synchronisation | A.8.17 | AU-8, SC-45 | 10.6 | 8.4 | | SNTP, gate before TLS | Partial |
| Wireless security | A.8.20, A.8.21 | AC-18, SC-40 | 2.3 | 12.6 | GO-ITS 25 | WPA3 default / WPA2 explicit, thresholds, no open networks; WPA2/WPA3-Enterprise (EAP-TLS, P-384) on request | Partial |
| Credential and key management | A.8.24, A.5.17 | IA-5, SC-12, SC-17 | 3.6, 8.3 | 3.10, 5 | CCCS ITSP.40.111 | P-384 / SHA-384 chain, PBES2 AES-256 key, write-once, never readable, pre-flight check | Partial (R27, R29) |
| Secure configuration baseline | A.8.9 | CM-2, CM-6, CM-7 | 2.2.1 | 4.1 | | `sdkconfig.defaults`, pinned ESP-IDF, CI `sdkconfig` check | Implemented |
| Secure development and testing | A.8.25 to A.8.29 | SA-11, SA-15, SI-10, SA-8 | 6.2.1, 6.2.4 | 16 | | tests in `tests/`, contracts, CI gates, `SAFETY:` rule, review checklist, STPA analysis | Implemented |
| Change management of security components | A.8.32 | CM-3, CM-4, SA-10 | 6.5.1 | 16 | | replaceable BLE adapter behind a tested profile, gated cut-over ([BLE-LAYER.md](BLE-LAYER.md)) | Implemented (cut-over not yet done) |
| Vulnerability and component inventory | A.8.8 | RA-5, SI-2, CM-8 | 6.3.1, 6.3.2, 6.3.3 | 2.1, 7, 16.4 | | `cargo-audit`, `Cargo.lock` shipped with artifacts, Dependabot | Partial (no SBOM file) |
| Supply chain and build integrity | A.5.21, A.8.32 | SA-10, SR-3, SR-4, SI-7 | 6.3.2, 6.5.1 | 16 | | locked, pinned, SHA-384 checksums, build record | Partial (R8) |
| Fail-safe behaviour | A.8.27 | SC-24, SI-17 | | | | panic reboot, watchdog, no remote termination, `fault` state | Implemented |
| Data at rest | A.8.24 | SC-28 | 3.5 (CHD only) | 3.11 | | NVS plaintext by default | Gap (R2, G7) |
| Logging and monitoring | A.8.15, A.8.16 | AU-2, AU-3, AU-6 | 10.2 | 8.2 | | UART console only | Gap (R7) |
| Firmware update and integrity | A.8.19 | SI-7, CM-3 | 6.5.1 | 4 | | none (reflash by cable) | Gap (R6) |

## Safety regulators: TSSA and CSA Group

Nothing in this firmware performs a regulated or safety-related function: GPIO4 only toggles a test output,
and telemetry is informational. TSSA (Ontario's technical safety regulator) and CSA Group standards become
relevant to the **end product** if it is ever connected to, or used to control or monitor, regulated
equipment (for example fuel-burning, pressure, elevating or electrical equipment) or is sold as a certified
electrical product. In that case:

1. Record a scope decision: does any output influence a safety function? If yes, this firmware must not be
   that function; use independent hardware interlocks and a separately developed safety layer.
2. Identify the applicable CSA product-safety and installation standards for the finished product and the
   TSSA program (if any) that regulates the equipment it is attached to.
3. Treat BLE and Wi-Fi as an attack path to that equipment in the threat model and keep the safety layer
   independent of them. The write-once lock and the physical reset are security controls, not safety interlocks.

This mapping stops here deliberately; choosing specific standards needs the end-product definition.

## Production hardening (not enabled by default)

Some of these burn eFuses and cannot be undone, so they are decisions, not defaults.

| Action | Mechanism | Closes |
|--------|-----------|--------|
| Secure Boot v2 | `CONFIG_SECURE_BOOT=y`, `CONFIG_SECURE_BOOT_V2_ENABLED=y`; choose the RSA-3072 scheme (the CNSA 1.0 key size); signing key in an HSM or CI secret store | unsigned firmware, T9, G6 |
| Flash encryption (release mode) | `CONFIG_SECURE_FLASH_ENC_ENABLED=y` (XTS-AES-128 on ESP32-C6) | T8, R2 (G7 remains) |
| NVS encryption (needs flash encryption) | `CONFIG_NVS_ENCRYPTION=y` | R2 |
| Disable debug and download paths | eFuse settings for JTAG and ROM download mode (also removes the ROM download mode that a held BOOT button selects) | physical access |
| Trust only your CA | custom certificate bundle (`CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE`) holding a P-384 CA instead of the default full bundle | R4, G4 |
| Pin TLS suites on the device | raw ESP-IDF HTTP client with `ciphersuites_list` | G3, G5 |
| Authenticate the device to the collector | mutual TLS via `client_certificate` and `private_key` in the HTTP client configuration, or a per-device token | R5 |
| CNSA-aligned Wi-Fi | WPA3-Enterprise 192-bit with certificate provisioning: **built in 0.6.0** (`wpa3-enterprise`), unverified on hardware | G1 (partly closed; see [ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md)) |
| Out-of-band passkey | factory-printed passkey or an authenticated provisioning bench | R1 |
| Signed OTA updates with rollback | ESP-IDF OTA with secure boot | R6 |
| Internal time source | configure the SNTP server list for your network | T5, G8 |
| Central logging | ship events to your SIEM over TLS | R7 |

## Residual risk register

| ID | Risk | Owner decision needed |
|----|------|-----------------------|
| R1 | Passkey is shown on the console; anyone with the serial port can pair | accept for lab; define out-of-band delivery for production |
| R2 | Wi-Fi passphrase and URL are plaintext in NVS unless flash/NVS encryption is enabled | enable before any field deployment |
| R3 | Before first use the device advertises and pairing is the only protection; the application-level lock-out (T12) limits guessing but is not time-limited per provisioning window | provision in a controlled place; consider a time-limited window |
| R4 | Default full CA bundle widens the trust set | switch to a custom bundle |
| R5 | No device authentication to the collector; device id is a constant | add mTLS or tokens and per-device ids |
| R6 | No OTA update or rollback | choose an update mechanism |
| R7 | No remote logging or tamper-evident audit trail | define log pipeline |
| R8 | Actions are pinned by major tag (`@v7`, `@v6`), not commit SHA | pin to SHAs with Dependabot |
| R9 | Merged image falls back to `espflash`'s bundled bootloader if the project-built one is not found (CI warns) | confirm the first CI run finds the project bootloader |
| R10 | This package was not compiled or run on hardware by its author (see BUILD-AND-TEST) | run CI and the hardware acceptance tests |
| R11 | The stable toolchain builds `std` for a Tier-3 target through `RUSTC_BOOTSTRAP=1`, which the Rust project does not support outside building the standard library | accept for the demo and watch CI; use the documented pinned-nightly fallback |
| R12 | The crate set is held back by `esp32-nimble` and ESP-IDF is 6.0.3 rather than 6.1.1 | follow the gated cut-over in [BLE-LAYER.md](BLE-LAYER.md); re-run `cargo audit` on every change |
| R13 | Kconfig ignores unknown symbols; the TLS-hardening symbols come from ESP-IDF 5.x and may not exist in 6.0.3 | read the CI `sdkconfig` report; rely on HAT-5 for the actual TLS behaviour; extend the check when adding settings |
| R14 | The lock can be removed by anyone with physical access to the BOOT button (by design), and the lock marker is plaintext in NVS | place the device so the button is not publicly reachable; enable secure boot and flash encryption; accept for non-NSS use |
| R15 | A device whose stored configuration becomes invalid (corruption) shows `fault` and needs a physical reset | acceptable; document the field procedure |
| R16 | Neither Wi-Fi Personal mode, nor the BLE link, is CNSA-aligned | see G1 and G2 in the CNSA document; decide whether CNSA applies to this deployment |
| R17 | The API calls listed under "Not run" in BUILD-AND-TEST are unverified; a wrong call would fail the firmware build, not weaken a control | first CI run |
| R18 | The STPA analysis was done by one analyst without review or a workshop; hazards or unsafe control actions may be missing | run a review with security, operations and the device owner; re-run on the triggers listed in STPA-ANALYSIS.md |
| R19 | The pairing lock-out can be triggered by anyone in range, which denies commissioning for 60 s up to 15 min (a reboot clears it); casual connect-and-leave scans count as failures | accept: the alternative is unlimited guessing; commission in a controlled place |
| R20 | Whether the HTTP client follows a redirect (including to `http://` or another host) is unverified | HAT-5 case (e) before any field use; the collector must not redirect |
| R21 | The default adapter keeps the original combined advertisement (name plus 128-bit UUID need 32 of 31 bytes) and cannot terminate a connection after a commit; both are unverified | HAT-18 and HAT-11 (c); the raw adapter fixes both once it passes HAT-19 |
| R22 | The raw-NimBLE adapter and `platform.rs` have never been compiled or run | BLE-LAYER.md cut-over gates G1 to G5 |
| R23 | The read-back after persisting goes through the NVS API and cannot see faults that API hides; overwriting secrets in RAM is best-effort (copies made by the allocator or the BLE stack are not reachable) | accept; enable flash and NVS encryption for field use (R2) |
| R24 | While a Wi-Fi connect or a POST blocks the main loop (up to the 10 s timeout) the BLE status and advertising decisions are not updated | accept; the reset button and the indicator no longer depend on the loop |
| R25 | An operator can commit values with a typo; the only correction is a physical factory reset | accept: operations decision; a confirmation protocol would need client-side support that cannot be tested here |
| R26 | Release artifacts are unsigned and carry no build provenance attestation; the only protection is naming, checksums and the rule to flash artifacts of `main` pushes only | add build provenance attestation and Secure Boot signing (R6, G6) |
| R27 | The device cannot check that the key passphrase is right or that the key belongs to the leaf certificate (it never decrypts the key); a wrong value is committed and the device cannot authenticate until a factory reset | run `scripts/check_enterprise_credentials.py` before every upload (it checks both); HAT-22 records what an operator sees |
| R28 | The validity period of the RADIUS server's certificate is probably not enforced: there is no trusted time before the association, and the supplicant's default for the time check was not verified, so an expired or not-yet-valid server certificate may be accepted | accept for the demo, or provide an authenticated time source and test (HAT-24); consider short-lived server certificates |
| R29 | The enterprise private key and its passphrase are stored together in NVS in plaintext, so the PKCS#8 envelope gives no protection against flash readout | enable flash and NVS encryption before field use (R2; only XTS-AES-128 on the ESP32-C6, G7) |
| R30 | The trust anchors for the RADIUS server certificate are the issuing certificates of the client chain: a server certificate from a different CA is refused, and an intermediate used as anchor trusts everything it issued; there is no separate server-CA characteristic | answer the question in ENTERPRISE-WIFI.md section 9; add a server-CA characteristic if the hierarchies differ |
| R31 | The enterprise path was never compiled or run: the `esp_eap_client_*` call sequence and length conventions (notably for the passphrase), the Kconfig symbol names, the device mbedTLS accepting PBES2 / PBKDF2-HMAC-SHA-384 / AES-256-CBC keys, the WPA3-Enterprise behaviour of `WPA2Enterprise` + PMF required, and the heap and watchdog needs of software P-384 handshakes next to the BLE stack | HAT-20, HAT-21, HAT-24; fix by adjusting `platform.rs` or the key protection policy |
