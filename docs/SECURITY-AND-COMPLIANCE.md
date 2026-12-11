# Security and compliance

## Scope and honesty statement

This is demo firmware. It does **not** store, process or transmit cardholder data and it implements **no
safety function**. The tables below are an engineering mapping of what the firmware and its pipeline do
against the frameworks you named. They are not an attestation, audit result or certification, and the
clause-level mapping to Ontario GO-ITS, CCCS and TSSA/CSA material should be confirmed by your standards
owner. Statuses are: **Implemented**, **Partial** (works but has a stated limit) and **Gap** (documented,
not implemented).

## Assets and trust boundaries

| Asset | Exposure |
|-------|----------|
| Wi-Fi passphrase and SSID | written over BLE, stored in NVS, used by the Wi-Fi driver |
| Telemetry URL | written and readable over BLE, stored in NVS, logged only as scheme and host |
| Telemetry data (device id, tick) | sent over HTTPS to the collector |
| Firmware image and build chain | built in GitHub Actions, flashed by operators |
| BLE pairing passkey | printed on the serial console |

Boundaries: BLE radio range, Wi-Fi/LAN, collector network, USB/UART and JTAG physical access, CI/CD pipeline.

## Threats and controls

| ID | Threat | Control in 0.3.0 | Residual |
|----|--------|------------------|----------|
| T1 | Anyone in BLE range writes Wi-Fi settings or reads the URL (CWE-306, CWE-319) | LE Secure Connections, MITM, bonding; `*_ENC` and `*_AUTHEN` on every characteristic; legacy pairing disabled in `sdkconfig.defaults`; random passkey per boot | Passkey on the console only; advertising is always on (R1, R3) |
| T2 | Malformed or oversized writes cause persistent boot failure or stop the main loop (CWE-20, CWE-400) | validation at write and at load; 512-byte cap; errors never leave the main loop | none known |
| T3 | Telemetry sent in clear text or to an impersonated server (CWE-319, CWE-295) | HTTPS only by default; certificate bundle validation; 10 s timeout | trust set is the default bundle (R4); no client authentication (R5) |
| T4 | Expired or not-yet-valid certificates accepted because the clock is wrong (CWE-298) | SNTP; `CONFIG_MBEDTLS_HAVE_TIME_DATE=y`; HTTPS posts wait for time sync | NTP source is the ESP-IDF default unless configured |
| T5 | Credentials leak through logs, URLs or artifacts (CWE-532, CWE-522, CWE-798) | redacting `Debug`, URL redaction, no credentials in URLs, no build-time credentials | console shows SSID and IP |
| T6 | Open or weak Wi-Fi (CWE-521) | passphrase required (8-63 chars or 64 hex), open networks only with `insecure-lab` | WPA2 is the minimum accepted; WPA3 depends on the access point |
| T7 | Physical access reads secrets from flash (CWE-312) | none by default | R2: enable flash and NVS encryption for production |
| T8 | Compromised dependency or tool in the build (supply chain) | `--locked`, pinned toolchain and tools, `cargo-audit`, Dependabot, checksums and build record | tags rather than SHAs for actions (R8) |
| T9 | Lab-only insecure options reach a release | feature is off by default; CI builds default features; validator checks the release command | none known |

## Control mapping

| Topic | ISO/IEC 27001:2022 Annex A | NIST SP 800-53 r5 | PCI DSS 4.0.1 (by analogy) | CIS Controls v8 | Canadian / Ontario references | Implementation | Status |
|-------|---------------------------|-------------------|-----------------------------|-----------------|-------------------------------|----------------|--------|
| Device access control and authentication | A.5.15, A.8.5 | AC-3, AC-18, IA-3, IA-5 | 8.3 | 4, 6 | GO-ITS 25 (security) family | authenticated, encrypted BLE; per-boot passkey | Partial |
| Input validation | A.8.28 | SI-10, SI-11 | 6.2.4 | 16 | | `config.rs`, tests `req_prov_*` | Implemented |
| Secrets in logs and artifacts | A.8.12, A.8.15 | IA-5(7), SI-11 | 6.2.4 | 3, 16 | | redaction, no build-time secrets | Implemented |
| Transport security | A.8.24, A.8.20, A.8.21 | SC-8, SC-13, SC-23 | 4.2.1 | 3.10 | CCCS ITSP.40.062, ITSP.40.111; GO-ITS 25 | HTTPS, bundle validation | Partial |
| Time synchronisation | A.8.17 | AU-8, SC-45 | 10.6 | 8.4 | | SNTP, gate before TLS | Partial |
| Wireless security | A.8.20, A.8.21 | AC-18 | 2.3 | 12.6 | GO-ITS 25 | passphrase policy, no open networks | Implemented |
| Secure configuration baseline | A.8.9 | CM-2, CM-6, CM-7 | 2.2.1 | 4.1 | | `sdkconfig.defaults`, pinned ESP-IDF | Implemented |
| Secure development and testing | A.8.25 to A.8.29 | SA-11, SA-15, SI-10 | 6.2.1, 6.2.4 | 16 | | tests in `tests/`, contracts, CI gates, review checklist | Implemented |
| Vulnerability and component inventory | A.8.8 | RA-5, SI-2, CM-8 | 6.3.1, 6.3.2, 6.3.3 | 2.1, 7, 16.4 | | `cargo-audit`, `Cargo.lock` shipped with artifacts, Dependabot | Partial (no SBOM file) |
| Supply chain and build integrity | A.5.21, A.8.32 | SA-10, SR-3, SR-4, SI-7 | 6.3.2, 6.5.1 | 16 | | locked, pinned, checksummed, build record | Partial (R8) |
| Fail-safe behaviour | A.8.27 | SC-24, SI-17 | | | | panic reboot, watchdog, no remote termination | Implemented |
| Data at rest | A.8.24 | SC-28 | 3.5 (CHD only) | 3.11 | | NVS plaintext by default | Gap (R2) |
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
   independent of them.

This mapping stops here deliberately; choosing specific standards needs the end-product definition.

## Production hardening (not enabled by default)

Some of these burn eFuses and cannot be undone, so they are decisions, not defaults.

| Action | Mechanism | Closes |
|--------|-----------|--------|
| Secure Boot v2 | `CONFIG_SECURE_BOOT=y`, `CONFIG_SECURE_BOOT_V2_ENABLED=y`, signing key in an HSM or CI secret store | unsigned firmware, T8 |
| Flash encryption (release mode) | `CONFIG_SECURE_FLASH_ENC_ENABLED=y` | T7, R2 |
| NVS encryption (needs flash encryption) | `CONFIG_NVS_ENCRYPTION=y` | R2 |
| Disable debug and download paths | eFuse settings for JTAG and ROM download mode | physical access |
| Trust only your CA | custom certificate bundle (`CONFIG_MBEDTLS_CUSTOM_CERTIFICATE_BUNDLE`) instead of the default full bundle | R4 |
| Authenticate the device to the collector | mutual TLS via `client_certificate` and `private_key` in the HTTP client configuration, or a per-device token | R5 |
| Out-of-band passkey and a provisioning window | factory-printed passkey, or stop advertising after provisioning or after a timeout, with a button to re-enable | R1, R3 |
| Signed OTA updates with rollback | ESP-IDF OTA with secure boot | R6 |
| Internal time source | configure the SNTP server list for your network | T4 |
| Central logging | ship events to your SIEM over TLS | R7 |

TLS policy note: the device is the TLS **client**; your server policy decides which suites are accepted. The
ESP-IDF mbedTLS client offers its own default suites, so confirm with HAT-5 that a handshake succeeds under
your server policy (for example one that removes CBC, DHE and AES-128) and record the negotiated suite.

## Residual risk register

| ID | Risk | Owner decision needed |
|----|------|-----------------------|
| R1 | Passkey is shown on the console; anyone with the serial port can pair | accept for lab; define out-of-band delivery for production |
| R2 | Wi-Fi passphrase and URL are plaintext in NVS unless flash/NVS encryption is enabled | enable before any field deployment |
| R3 | BLE advertising never stops; no pairing-attempt lockout beyond what NimBLE provides | add a provisioning window |
| R4 | Default full CA bundle widens the trust set | switch to a custom bundle |
| R5 | No device authentication to the collector; device id is a constant | add mTLS or tokens and per-device ids |
| R6 | No OTA update or rollback | choose an update mechanism |
| R7 | No remote logging or tamper-evident audit trail | define log pipeline |
| R8 | Actions are pinned by major tag (`@v7`, `@v6`), not commit SHA | pin to SHAs with Dependabot |
| R9 | Merged image falls back to `espflash`'s bundled bootloader if the project-built one is not found (CI warns) | confirm the first CI run finds the project bootloader |
| R10 | This package was not compiled or run on hardware by its author (see BUILD-AND-TEST) | run CI and the hardware acceptance tests |
| R11 | The stable toolchain builds `std` for a Tier-3 target through `RUSTC_BOOTSTRAP=1`, which the Rust project does not support outside building the standard library; a future compiler release can break or change it | accept for the demo and watch CI; use the documented pinned-nightly fallback or wait for a supported path |
| R12 | The crate set is held back by `esp32-nimble` (`esp-idf-svc` 0.53, `esp-idf-sys` 0.38) and ESP-IDF is 6.0.3 rather than 6.1.1; fixes that land only in newer releases are not received | track `esp32-nimble`; decide on a BLE-layer replacement if it stalls; re-run `cargo audit` on every change |
| R13 | `sdkconfig.defaults` symbols are written for ESP-IDF 5.x/6.x names and Kconfig ignores unknown symbols; only the settings CI checks are guaranteed to be applied | extend the CI `sdkconfig` check when adding security-relevant settings; re-run HAT-1 to HAT-3 after any ESP-IDF change |
