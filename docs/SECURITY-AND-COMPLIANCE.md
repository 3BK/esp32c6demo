# Security and compliance

## Scope and honesty statement

This is demo firmware. It does **not** store, process or transmit cardholder data and it implements **no
safety function**. The tables below are an engineering mapping of what the firmware and its pipeline do
against the frameworks you named. They are not an attestation, audit result or certification, and the
clause-level mapping to Ontario GO-ITS, CCCS and TSSA/CSA material should be confirmed by your standards
owner. Statuses are: **Implemented**, **Partial** (works but has a stated limit) and **Gap** (documented,
not implemented). "Implemented" here means *written and tested on the host*; **nothing in `src/fw/` has been
compiled or run** ([BUILD-AND-TEST.md](BUILD-AND-TEST.md#what-was-and-was-not-verified)), so every control
that depends on the firmware wiring is also listed as unverified in the risk register (R39, R45, R46).
Cryptographic strength against NSA's CNSA 1.0 and 2.0 is assessed separately in
[CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md), including the gap register G1 to G12. A systems-theoretic hazard
analysis (STAMP/STPA) of the provisioning, reset, scheduling and build processes is in
[STPA-ANALYSIS.md](STPA-ANALYSIS.md); the threats below that came from it are marked *(STPA)*.

Version 0.9.0 replaced the ESP-IDF / FreeRTOS runtime of 0.8.0 with `esp-hal`, `esp-rtos` and Embassy
([ARCHITECTURE.md](ARCHITECTURE.md)). The ESP-TEE vault, the NVS partition and NimBLE are gone, and the generated
`sdkconfig` baseline is removed. The new runtime introduces its own hazards: a cooperative scheduler, a hand-written
flash store, a clock that must be set, and a TLS library whose date check is off by default. The section "Threats and
controls" covers both.

## Assets and trust boundaries

| Asset | Exposure |
|-------|----------|
| Wi-Fi passphrase and SSID | written over BLE once, stored in the configuration store (flash), used by the Wi-Fi driver |
| Telemetry target (URL) | written over BLE once, stored in the configuration store, logged only as scheme and host, not readable over BLE |
| Telemetry data (device id, tick) | sent over HTTPS to the collector |
| Firmware image and build chain | built in GitHub Actions, flashed by operators |
| BLE pairing passkey | printed on the serial console |
| Provisioning lock (commit marker) | one marker word in a flash slot; cleared only by a personality reset |
| Enterprise credentials (EAP-TLS) | an identity, a P-384 certificate chain, an encrypted PKCS#8 private key and its passphrase: written over BLE once; the key is decrypted with the passphrase at the commit and stored only as an AES-256-GCM ciphertext under a KEK that the HMAC peripheral derives from an eFuse key and a stored handle (the passphrase and the key are never stored); the plain DER exists in RAM while a Wi-Fi session starts and in the radio driver while it runs; never readable over BLE, never logged |
| The eFuse HMAC key | burned once per board; software cannot read it; the root of the vault |
| The KEK handle | 32 random bytes in a flash sector of its own; not secret, but erasing it destroys the KEK |
| The wall clock | set by SNTP; decides whether a TLS certificate is within its lifetime |

Boundaries: BLE radio range (first use only), Wi-Fi/LAN, collector network, USB/UART, JTAG and the BOOT button
(physical access), CI/CD pipeline, the crates.io supply chain.

## Threats and controls

| ID | Threat | Control in 0.9.0 | Residual |
|----|--------|------------------|----------|
| T1 | Anyone in BLE range writes Wi-Fi settings or reads the URL (CWE-306, CWE-319) | LE Secure Connections with MITM protection, **no bonding**; the link check of the tested profile on **every** read and write, independent of attribute permissions; random passkey per pairing attempt; configuration characteristics write-only; one connection at a time | passkey on the console only (R1); BLE crypto is not CNSA (G2); the `trouble-host` calls are unverified (R46) |
| T2 | A paired or compromised client **changes the configuration after deployment** (repoints telemetry, swaps the SSID) (CWE-284, CWE-345) | write-once: stage, one validated commit, then every write rejected; BLE advertising stops; the lock is a persisted marker, a reboot never unlocks | physical personality reset is possible by design (T10) |
| T3 | Malformed or oversized writes cause persistent boot failure or stop the device (CWE-20, CWE-400) | validation at stage, at commit and at load; 512-byte cap; invalid stored data gives `fault`, not a crash; errors never end a task | none known |
| T4 | Telemetry sent in clear text or to an impersonated server (CWE-319, CWE-295) | HTTPS only by default; the only trust anchor is the CA in `certs/collector-ca.pem` (the placeholder refuses every session); the collector's TLS policy is in the contract | **the date check of the TLS library is not enabled (R44)**; suites are not pinned on the device (G3); no client authentication (R5) |
| T5 | Expired or not-yet-valid certificates accepted because the clock is wrong or absent (CWE-298) | the device does not start a TLS session until SNTP has set the clock (`should_post_telemetry`); the clock logic rejects implausible answers (garbage, not an attacker who answers well) | the hook that gives the TLS library the date is **not installed** (R44); SNTP is unauthenticated (R41, G8) |
| T6 | Credentials leak through logs, URLs or artifacts (CWE-532, CWE-522, CWE-798) | redacting `Debug`, URL redaction, no credentials in URLs, no build-time credentials, no BLE read-back; the panic handler prints the place, never the message; only three `println!` lines are allowed (checked) | the console shows SSID and IP |
| T7 | Open or weak Wi-Fi, or a silent downgrade to a weaker mode (CWE-521, CWE-757) | passphrase required; mode `wpa3` by default with a WPA3 threshold; `wpa2` only by explicit choice; open networks only with `insecure-lab` | neither Personal mode is CNSA (G1); the `esp-radio` configuration names are unverified (R45) |
| T8 | Physical access reads secrets from flash (CWE-312) | a personality reset erases the store and the handle; an enterprise key is only a ciphertext whose KEK needs the eFuse key | the personal passphrase is plaintext flash unless flash encryption is on (R2, G7) |
| T9 | Compromised dependency or tool in the build (supply chain) | `--locked`, pinned toolchain and tools, `cargo-audit`, Dependabot, SHA-384 checksums and build record, the forbidden-dependency check | **no `Cargo.lock` exists yet and the versions are unresolved (R46)**; tags rather than SHAs for actions (R8) |
| T10 | Someone with physical access wipes or re-provisions a device | 10 s hold of a button reachable only at the device; the reset also destroys the old secrets; a new pairing needs the console passkey | physical access defeats the lock by design (R14); Secure Boot and a sealed enclosure raise the bar |
| T11 | Lab-only insecure options reach a release | the feature is off by default; CI builds default features; the validator checks the release command | none known |
| T12 *(STPA)* | A party in range brute-forces the 6-digit passkey (CWE-307) | pairing lock-out: 5 failed sessions, then advertising stops for 60 s, doubling to 15 min; the passkey is generated for every pairing attempt | whether `trouble-host` enforces its own repeated-attempts delay is unverified; the lock-out can deny commissioning for a while (R19) |
| T13 *(STPA)* | A commit uses values staged by someone else earlier, or a stale authorisation survives (CWE-285, CWE-613) | staged values discarded when a connection starts or ends (a flag raised by the connection's `Drop`, acted on by the control task and by the next connection); no bonds | the clean-up is asynchronous: for up to 500 ms after a disconnect the values are still staged, but no writer can reach them without a new connection, which cleans first |
| T14 *(STPA)* | The owner cannot reset the device because it is busy, or a reset races a commit and leaves a half-configured device (CWE-362) | the button is its own 100 ms task; the reset asks a commit in progress to stop, takes the locks, destroys the KEK first, erases the store, wipes RAM | physical access defeats the lock by design (R14); a flash erase stalls the CPU (R42) |
| T15 *(STPA)* | Telemetry follows a redirect to cleartext or another host (CWE-601) | the HTTPS client reads the status line only and treats a redirect as a failure; the contract says the collector must not redirect | by inspection only until HAT-5 case (e) (R20) |
| T16 *(STPA)* | A client uploads credentials that weaken the link: P-256 or RSA keys, SHA-256 signatures, a key protected with AES-128 or HMAC-SHA-256 or not at all (CWE-326, CWE-327) | the commit refuses anything but P-384 / ECDSA-SHA-384 certificates and a PBES2 / PBKDF2-HMAC-SHA-384 or -512 / AES-256-CBC key, each with a named reason (REQ-ENT-001, REQ-ENT-002) | the device does not verify signatures; the pre-flight script does |
| T17 *(STPA)* | A malformed, duplicated or truncated chunked upload corrupts the credentials or crashes the parser (CWE-20, CWE-130) | strict PEM and base64, a bounded DER reader that never panics (truncation and byte-flip sweeps in the tests), whole-value validation at the commit, size caps, an empty write clears | none known |
| T18 *(STPA)* | The device associates with a rogue RADIUS server or access point (CWE-295, CWE-757) | at least one CA in the chain, always installed as trust anchor; WPA3-Enterprise 192-bit requires protected management frames; no WPA2-Enterprise downgrade expected (HAT-21) | server certificate validity period (R28); trust anchors come from the client chain (R30); behaviour unverified (R31, R45) |
| T19 *(STPA)* | The private key and its passphrase are read from flash or intercepted on the BLE link (CWE-312, CWE-319) | flash holds only a ciphertext and a handle; the passphrase is never stored; neither is readable over BLE; the passphrase, the PEM, the DER and the KEK are scrubbed after the commit (REQ-VAULT-003) | the BLE link is weaker than the credentials (R16, G2); the key is plain in RAM while Wi-Fi runs (R33) |
| T20 *(STPA)* | A wrong passphrase or a key that does not match the certificate is committed and the device can never authenticate (availability, CWE-1284) | a wrong passphrase is refused at the commit; the pre-flight script checks the key against the certificate; recovery is the personality reset | a key without an embedded public point cannot be matched on the device (R27) |
| T21 *(STPA)* | An enterprise private key is accepted and stored on a device that cannot protect it, because the operator believes it is protected (CWE-922, CWE-311) | key-store policy gate: below the required level (`hw-sealed`) the first enterprise write, `kek-init` included, is refused (ATT 156), nothing is staged; the level is measured at boot by a vault probe and fails closed (REQ-KEY-001, REQ-KEY-002, REQ-VAULT-005) | the 0.7.0 requirement (hardware-resident) cannot be met on the ESP32-C6; `hw-sealed` is what is built, and its backend is unverified (R32, R39) |
| T22 *(STPA)* | Secrets linger in RAM or heap after use: reallocated buffers, temporaries, read buffers, a second resident copy (CWE-226, CWE-244, CWE-316) | `SecretString`, `SecretBytes`, `SecretBuf`, `Pbkdf2Block`, `Kek`: scrubbed on drop and never reallocated; the shared copy is released once the Wi-Fi task has its own (REQ-RAII-001, -002, -006) | copies in the radio driver and the allocator are out of reach (R33); with `panic = "abort"` no `Drop` runs on a panic (R43) |
| T23 *(STPA)* | A failed or aborted commit leaves a private key, a passphrase or a commit marker in flash (CWE-459) | the commit is built in RAM (`ImageStage`), written to the inactive slot, read back and checked before the marker is written; a dropped transaction writes nothing (REQ-RAII-003, REQ-STORE-001..004) | flash may retain erased data physically until encryption makes it unreadable (R2) |
| T24 *(STPA)* | The radio driver keeps credentials after the station stopped or the configuration was wiped (CWE-672) | the Wi-Fi task obeys an explicit `radio_stop` protocol and the chip restarts at every personality reset (REQ-RAII-004) | the driver's copies cannot be scrubbed (R33); the protocol is unverified on hardware (R45) |
| T25 *(STPA)* | An AES-GCM nonce repeats under one key, so plaintext is recovered and ciphertexts are forged (CWE-323) | a KEK encrypts exactly once (a second `seal` fails with `KekUsed`); every commit has its own random handle and therefore its own KEK; a fresh random IV per seal (REQ-VAULT-002, REQ-VAULT-007) | the quality of the hardware RNG is not validated (G11) |
| T26 *(STPA)* | The passphrase, the PEM or the DER of the private key is persisted or logged (CWE-312, CWE-532) | only the sealed record is stored; the passphrase never is; `Debug` redacts; every working copy is scrubbed; the validator checks that the store code never writes them (REQ-VAULT-003) | copies outside the firmware's reach (R33) |
| T27 *(STPA)* | A leftover KEK handle is reused, or a KEK outlives the personality it belonged to (CWE-324, CWE-459) | the handle of an unused KEK lives only in RAM and dies with the connection; a stale handle found at boot is erased; a personality reset erases the handle first, which makes the KEK underivable (REQ-VAULT-002, REQ-VAULT-006) | a flash sector that cannot be erased would break this (R39) |
| T28 *(STPA)* | A hostile key file (a huge PBKDF2 count) stalls the executor so commissioning, the reset button or the link fails (CWE-400) | 1000 to 20000 iterations are accepted and checked when the key is uploaded; the decryption runs in slices of 64 iterations with a yield between them (REQ-EMB-001) | the real slice time is unmeasured (R38, HAT-33) |
| T29 *(STPA)* | A task that never awaits starves the BLE host, the reset button and the telemetry on the single cooperative executor, and nothing crashes (CWE-835, CWE-400) | every task reports to a supervisor on every pass; the supervisor feeds the 8 s hardware watchdog only while all tasks have reported within 5 s; otherwise the chip resets (REQ-EMB-004) | a flash erase blocks everything for its duration (R42); the supervisor is itself a task, which is why the watchdog is the last line (HAT-36) |
| T30 *(STPA)* | A power cut or a flash error during a commit or a reset corrupts the configuration, or lets a half-written image be read as a valid one (CWE-345, CWE-404) | two slots written like a journal: new image to the inactive slot, read back, checked through the boot path, **marker written last**; CRC-32; the newest valid slot wins; the previous configuration survives a cut at any flash operation (REQ-STORE-001..004; tested with power-loss injection at every operation) | the test flash is a RAM model, not the chip (HAT-37); flash wear is not measured |
| T31 *(STPA)* | The staged values change while a sliced commit is decrypting, so the decrypted key belongs to values that are no longer there (CWE-367) | a generation counter moves with every stage, clear and wipe; `commit_prepared` refuses a commit whose generation moved (REQ-EMB-002) | none known |
| T32 *(STPA)* | A false or missing time makes certificate lifetimes meaningless (CWE-298, CWE-345) | an SNTP answer must be a server answer (mode 4, version 3 or later, a synchronised server, stratum 1 to 15, a non-zero timestamp) and the clock refuses any time before 2020; the clock then follows the monotonic timer and asks to be set again every hour (REQ-EMB-005) | SNTP is unauthenticated (R41, G8); a device on a private network should use its own time source |
| T33 *(STPA)* | A flash erase or write stalls instruction fetch long enough to drop the BLE link or miss the watchdog (CWE-400) | flash operations happen only in a commit and in a personality reset, both rare and attended | the stall time is unmeasured (R42, HAT-39) |
| T34 *(STPA)* | RAM keeps secrets across a panic reset, because `Drop` does not run with `panic = "abort"` and a reset does not clear RAM (CWE-226) | the panic handler resets at once and prints no message; secrets live in RAM only while in use | no boot-time RAM scrub exists (R43) |
| T35 *(STPA)* | A dependency version is unresolved or moves between builds, or C code under a "Rust" TLS library brings memory-unsafe code (CWE-1357, CWE-829) | CI refuses to build without a committed `Cargo.lock`; a forbidden-dependency check; `cargo-audit`; the library has no `unsafe` | the versions are **not yet resolved** (R46); `mbedtls-rs` is C underneath (R46) |

## Control mapping

| Topic | ISO/IEC 27001:2022 Annex A | NIST SP 800-53 r5 | PCI DSS 4.0.1 (by analogy) | CIS Controls v8 | Canadian / Ontario references | Implementation | Status |
|-------|----------------------------|-------------------|----------------------------|-----------------|-------------------------------|----------------|--------|
| Device access control and authentication | A.5.15, A.8.5 | AC-3, AC-7, AC-18, IA-3, IA-5 | 8.3, 8.3.4 | 4, 6 | GO-ITS 25 (security) family | authenticated, encrypted, unbonded BLE; random passkey; lock-out after repeated failures; advertising only while unprovisioned | Partial |
| Configuration change control (runtime) | A.8.9, A.8.32 | CM-3, CM-5, CM-6 | 2.2.1, 6.5.1 | 4.1 | | write-once lock; physical personality reset | Implemented |
| Input validation | A.8.28 | SI-10, SI-11 | 6.2.4 | 16 | | `config.rs`, tests `req_prov_*` | Implemented |
| Secrets in logs and artifacts | A.8.12, A.8.15 | IA-5(7), SI-11 | 6.2.4 | 3, 16 | | redaction, write-only characteristics, no build-time secrets, three permitted `println!` lines | Implemented |
| Transport security | A.8.24, A.8.20, A.8.21 | SC-8, SC-13, SC-23 | 4.2.1 | 3.10 | CCCS ITSP.40.062, ITSP.40.111; GO-ITS 25 | HTTPS, single-CA trust anchor, collector policy; clock gate | **Partial: date check not enabled (R44)** |
| Cryptographic standards | A.8.24 | SC-12, SC-13 | 3.6, 4.2.1 | 3.10 | CCCS ITSP.40.111 | [CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md) | Partial |
| Time synchronisation | A.8.17 | AU-8, SC-45 | 10.6 | 8.4 | | SNTP with plausibility checks over a monotonic clock, gate before TLS | Partial (R41) |
| Wireless security | A.8.20, A.8.21 | AC-18, SC-40 | 2.3 | 12.6 | GO-ITS 25 | WPA3 default / WPA2 explicit, thresholds, no open networks; WPA2/WPA3-Enterprise (EAP-TLS, P-384) on request | Partial |
| Credential and key management | A.8.24, A.5.17 | IA-5, SC-12, SC-17, SC-28 | 3.6, 8.3 | 3.10, 5 | CCCS ITSP.40.111 | P-384 / SHA-384 chain, PBES2 AES-256 key decrypted at the commit and sealed under an eFuse-rooted KEK, write-once, never readable, passphrase never stored, pre-flight check, key-store policy gate | **Gap against the 0.7.0 requirement (R32); Partial otherwise (R27, R33, R39, R40, R47)** |
| Information handling and clean-up | A.8.10, A.8.11 | SI-12, MP-6, SC-4 | 3.1, 3.2 | 3.3, 3.5 | | scrubbing owners for every secret, a transactional commit, the KEK handle erased by a reset, the Wi-Fi task stopped before the chip restarts | Partial (R33, R43) |
| Secure configuration baseline | A.8.9 | CM-2, CM-6, CM-7 | 2.2.1 | 4.1 | | pinned toolchain and target; forbidden-dependency check in CI; the partition table is checked at boot | Partial (the baseline of 0.8.0 was a generated `sdkconfig`, which no longer exists) |
| Secure development and testing | A.8.25 to A.8.29 | SA-11, SA-15, SI-10, SA-8 | 6.2.1, 6.2.4 | 16 | | tests in `tests/`, contracts, CI gates, no `unsafe` in the library, no `unwrap`/`expect`, review checklist, STPA analysis | Implemented (host side) |
| Change management of security components | A.8.32 | CM-3, CM-4, SA-10 | 6.5.1 | 16 | | the BLE rules live in a tested profile behind one adapter file | Implemented (the adapter is unverified, R46) |
| Vulnerability and component inventory | A.8.8 | RA-5, SI-2, CM-8 | 6.3.1, 6.3.2, 6.3.3 | 2.1, 7, 16.4 | | `cargo-audit`, `Cargo.lock` shipped with artifacts, Dependabot | **Gap until `Cargo.lock` exists (R46)**; no SBOM file |
| Supply chain and build integrity | A.5.21, A.8.32 | SA-10, SR-3, SR-4, SI-7 | 6.3.2, 6.5.1 | 16 | | locked, pinned, SHA-384 checksums, build record | Partial (R8, R46) |
| Fail-safe behaviour | A.8.27 | SC-24, SI-17 | | | | panic resets the chip; hardware watchdog fed only while every task reports; `fault` state; the safe state is a reset | Implemented (unverified on hardware) |
| Data at rest | A.8.24 | SC-28 | 3.5 (CHD only) | 3.11 | | the enterprise key is only a ciphertext; the KEK is derived and never stored; the rest of the store (SSID, personal passphrase, chain) is plaintext unless flash encryption is on | Partial (R2, G7) |
| Integrity of stored configuration | A.8.24, A.8.13 | SI-7, CP-9 | | 11 | | two slots, CRC-32, marker last, read-back, power-loss tests | Implemented (host); hardware HAT-37 |
| Logging and monitoring | A.8.15, A.8.16 | AU-2, AU-3, AU-6 | 10.2 | 8.2 | | serial console only | Gap (R7) |
| Firmware update and integrity | A.8.19 | SI-7, CM-3 | 6.5.1 | 4 | | none (reflash by cable) | Gap (R6) |

## Safety regulators: TSSA and CSA Group

Nothing in this firmware performs a regulated or safety-related function: the status indicator on GPIO10 only
blinks, and telemetry is informational. TSSA (Ontario's technical safety regulator) and CSA Group standards become
relevant to the **end product** if it is ever connected to, or used to control or monitor, regulated
equipment (for example fuel-burning, pressure, elevating or electrical equipment) or is sold as a certified
electrical product. In that case:

- Record a scope decision: does any output influence a safety function? If yes, this firmware must not be
  that function; use independent hardware interlocks and a separately developed safety layer.
- Identify the applicable CSA product-safety and installation standards for the finished product and the
  TSSA program (if any) that regulates the equipment it is attached to.
- Treat BLE and Wi-Fi as an attack path to that equipment in the threat model and keep the safety layer
  independent of them. The write-once lock and the physical reset are security controls, not safety interlocks.
- Note that a cooperative single-executor design with a watchdog reset is **not** a safety architecture: a reset
  is the safe state of *this* demo, not of anything it might one day control.

This mapping stops here deliberately; choosing specific standards needs the end-product definition.

## Production hardening (not enabled by default)

Some of these burn eFuses and cannot be undone, so they are decisions, not defaults.

| Action | Mechanism | Closes |
|--------|-----------|--------|
| **Burn the eFuse HMAC key** | one 256-bit key, purpose `HMAC_UP`, read-protected and write-protected, in a manufacturing step; check with `espefuse summary` | enterprise Wi-Fi is unavailable without it; R35, R47 |
| Secure Boot v2 | RSA-3072 scheme (the CNSA 1.0 key size); signing key in an HSM or CI secret store; configured through the ESP-IDF second-stage bootloader that `espflash` writes. How this is done for a bare-metal application was **not verified** | unsigned firmware, T9, G6 |
| Flash encryption | XTS-AES-128 on the ESP32-C6; the data partitions are encrypted with the rest; `esp-storage` needs its encrypted-write variants, which were **not verified** | T8, R2 (G7 remains) |
| Disable debug and download paths | eFuse settings for JTAG and the ROM download mode (this also removes the ROM download mode that a held BOOT button selects) | physical access, R36 |
| Trust only your CA | replace `certs/collector-ca.pem` with your P-384 CA | R4, G4 |
| Install the TLS date check | give `mbedtls-rs` the wall clock from `Clock::unix_seconds` (its wall-clock hook) | R44 |
| Pin TLS suites on the device | only if the `mbedtls-rs` session configuration allows it | G3, G5 |
| Authenticate the device to the collector | mutual TLS or a per-device token | R5 |
| CNSA-aligned Wi-Fi | WPA3-Enterprise 192-bit with certificate provisioning: built, unverified on hardware | G1 (partly closed; see [ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md)) |
| Out-of-band passkey | factory-printed passkey or an authenticated provisioning bench | R1 |
| Signed OTA updates with rollback | an update mechanism for the Embassy firmware; none exists | R6 |
| Internal time source | set `NTP_SERVER` to your own server and filter NTP at the firewall | T32, R41, G8 |
| Central logging | ship events to your SIEM over TLS | R7 |

## Residual risk register

Rows marked *closed in 0.9.0* are kept so that earlier references still resolve; they say what replaced them.

| ID | Risk | Owner decision needed |
|----|------|-----------------------|
| R1 | Passkey is shown on the console; anyone with the serial port can pair | accept for lab; define out-of-band delivery for production |
| R2 | The Wi-Fi passphrase and URL are plaintext in the configuration store (flash) unless flash encryption is enabled; the encrypted-write support of `esp-storage` is unverified | enable flash encryption before any field deployment, and verify it with HAT-26 |
| R3 | Before first use the device advertises and pairing is the only protection; the application-level lock-out (T12) limits guessing but is not time-limited per provisioning window | provision in a controlled place; consider a time-limited window |
| R4 | The only trust anchor is the CA in `certs/collector-ca.pem`; the placeholder refuses every session, a wrong CA widens trust | replace the placeholder with your P-384 CA before any use |
| R5 | No device authentication to the collector; device id is a constant | add mTLS or tokens and per-device ids |
| R6 | No OTA update or rollback | choose an update mechanism |
| R7 | No remote logging or tamper-evident audit trail | define log pipeline |
| R8 | Actions are pinned by major tag (`@v7`, `@v6`), not commit SHA | pin to SHAs with Dependabot |
| R9 | The merged flash image is made with `espflash save-image` flags that are **unverified** for espflash 4.x; a wrong image is possible | confirm on the first CI run and with HAT-8 |
| R10 | This package was not compiled or run on hardware by its author (see BUILD-AND-TEST) | run CI and the hardware acceptance tests |
| R11 | *Closed in 0.9.0.* The 0.8.0 firmware built `std` for a Tier 3 target through `RUSTC_BOOTSTRAP`; the Tier 2 target of 0.9.0 needs no such exception | none |
| R12 | *Closed in 0.9.0, replaced by R46.* The 0.8.0 crate set was held back by `esp32-nimble`; that crate is gone | resolve the new set (R46) |
| R13 | *Closed in 0.9.0.* The 0.8.0 generated-configuration check had no counterpart because there is no Kconfig; the forbidden-dependency check of the firmware job replaces it, and the TLS suite evidence is HAT-5 | none |
| R14 | The lock can be removed by anyone with physical access to the BOOT button (by design), and the lock marker is plaintext in flash | place the device so the button is not publicly reachable; enable secure boot and flash encryption; accept for non-NSS use |
| R15 | A device whose stored configuration becomes invalid (corruption) shows `fault` and needs a physical reset | acceptable; document the field procedure |
| R16 | Neither Wi-Fi Personal mode, nor the BLE link, is CNSA-aligned | see G1 and G2 in the CNSA document; decide whether CNSA applies to this deployment |
| R17 | The API names listed as UNVERIFIED in the headers of `src/fw/*.rs` are written from memory or from examples; a wrong name fails the build, it does not weaken a control | first CI run; fix one file at a time |
| R18 | The STPA analysis was done by one analyst without review or a workshop; hazards or unsafe control actions may be missing | run a review with security, operations and the device owner; re-run on the triggers listed in STPA-ANALYSIS.md |
| R19 | The pairing lock-out can be triggered by anyone in range, which denies commissioning for 60 s up to 15 min (a reboot clears it); casual connect-and-leave scans count as failures | accept: the alternative is unlimited guessing; commission in a controlled place |
| R20 | The HTTPS client reads only the status line and treats a redirect as a failure (inspection); not yet shown on hardware | HAT-5 case (e) before any field use; the collector must not redirect |
| R21 | *Closed in 0.9.0.* The 0.8.0 default adapter's combined advertisement needed 32 of 31 bytes; the name now goes in the scan response (HAT-18 shows what scanners display) | none |
| R22 | *Closed in 0.9.0 (the raw adapter is gone).* The single `trouble-host` adapter is unverified: see R46 | HAT-1 to HAT-3, HAT-11 to HAT-18 on the first image |
| R23 | The read-back after persisting goes through the flash driver and cannot see faults it hides; overwriting secrets in RAM is best-effort (copies made by the allocator are not reachable) | accept; enable flash encryption for field use (R2) |
| R24 | While a task awaits a slow operation the others continue, and the control task refreshes the status every 500 ms; only a flash erase or write stalls everything (R42) | accept |
| R25 | An operator can commit values with a typo; the only correction is a physical personality reset | accept: operations decision; a confirmation protocol would need client-side support that cannot be tested here |
| R26 | Release artifacts are unsigned and carry no build provenance attestation; the only protection is naming, checksums and the rule to flash artifacts of `main` pushes only | add build provenance attestation and Secure Boot signing (R6, G6) |
| R27 | The device cannot tell that a key *without an embedded public point* belongs to the leaf certificate (OpenSSL 3 writes none); it can tell for a key that carries one, and it refuses a wrong passphrase | run `scripts/check_enterprise_credentials.py` before every upload; HAT-22 records what an operator sees |
| R28 | The supplicant's time check on the RADIUS server certificate: the device has no trusted time before the association, and the behaviour of the `esp-radio` EAP configuration is unverified. If the check is on, a server certificate may be refused as not yet valid and the association fails | HAT-24 shows which it is; then provide a trusted time source before association, or decide explicitly about the check |
| R29 | Until 0.7.x the enterprise private key and its passphrase were stored together in plaintext, so the PKCS#8 envelope protected nothing against anyone who could read the storage. **Since 0.8.0 only the sealed record is stored and the passphrase never is**; what remains is the dependence on the KEK (R39, R40) | enterprise devices committed by 0.6.x or 0.7.x are faulted and need a personality reset; the personal passphrase is still plaintext (R2) |
| R30 | The trust anchors for the RADIUS server certificate are the issuing certificates of the client chain: a server certificate from a different CA is refused, and an intermediate used as anchor trusts everything it issued; there is no separate server-CA characteristic | answer the question in ENTERPRISE-WIFI.md section 9; add a server-CA characteristic if the hierarchies differ |
| R31 | The enterprise path was never compiled or run: the length conventions and the certificate/key hand-over to the radio driver, the device's Mbed TLS accepting the key, the WPA3-Enterprise behaviour, and the heap and time needs of software P-384 handshakes next to BLE (see R45 for the `esp-radio` configuration names) | HAT-20, HAT-21, HAT-24; fix by adjusting `src/fw/wifi.rs` or the key protection policy |
| R32 | **The 0.7.0 requirement is not met and is replaced.** A hardware-resident P-384 key cannot be built on the ESP32-C6: it has no ECDSA peripheral, its ECC accelerator handles P-256 at most, the digital-signature peripheral is RSA only, and the Wi-Fi driver takes the key as a buffer. What is built is `hw-sealed`: the key is a ciphertext at rest under a KEK that only the HMAC peripheral can compute, and plain in RAM while Wi-Fi runs | owner decision (KEY-PROTECTION.md section 8): accept `hw-sealed`, use a chip or module with a real secure element, or keep enterprise Wi-Fi unavailable |
| R33 | At `hw-sealed` the key is still in firmware-visible RAM while Wi-Fi runs (the radio driver needs it for every handshake), and transiently when the vault opens the record and during the commit; the owners narrow the window and keep one copy under the firmware's control, but cannot reach copies made by the radio driver, the allocator or the CPU | accept; a memory-safety bug in firmware exposes the key; keep the firmware small and reviewed |
| R34 | The key-store level is measured by a **run-time probe** (the vault answered); the probe proves the HMAC peripheral computed something, not that the eFuse key is read-protected, that debug is closed or that this is the build that was reviewed. No probe answer fails closed (level `none`) | HAT-29 and HAT-25 on every image; verify the eFuse summary at manufacture |
| R35 | The eFuse HMAC key must be burned before first use, once per board, in a block with purpose `HMAC_UP`; it cannot be undone, generated on the device or read back; it uses one of six key blocks for good. A personality reset does not recover it and does not need a new one | pre-burn a key deliberately in a manufacturing step; decide who holds the key and whether boards share one |
| R36 | `hw-sealed` assumes JTAG is disabled and the ROM download mode is closed or secure-only; none of that is checked at run time | the hardening checklist and HAT-25, HAT-26, HAT-34 |
| R37 | The PBES2 decryption (SHA-384 / SHA-512, HMAC, PBKDF2, AES-256 inverse cipher) is **new, hand-written, safe Rust** in `src/pbes2.rs`: independently checked only by known-answer tests computed with OpenSSL and `hashlib`, **not independently reviewed**, not constant-time (secret-indexed tables, a padding check that is a local oracle), and never compiled by its author | review it or replace it with a vetted crate (needs network access to update `Cargo.lock`); the tests in `tests/pbes2_kat.rs` and `tests/pbkdf2_stepper.rs` are the contract |
| R38 | The key is decrypted in software in slices of `PBKDF2_SLICE_ITERATIONS` (64) between yields to the executor. SHA-384 / SHA-512 have no hardware support on the ESP32-C6 and 64-bit arithmetic is emulated, so a slice may take longer than the 50 ms the design assumes, and 20 000 iterations take seconds in total | HAT-33 measures it; lower `PBKDF2_SLICE_ITERATIONS` if a slice exceeds about 50 ms |
| R39 | **The hardware vault backend is unverified**: the `esp-hal` HMAC calls (`Hmac::new`, `init`, `configure`, `update`, `finalize`) were written from memory, the `aes-gcm` wiring was checked only against `cryptography` in Python, and the flash sector handling of the KEK handle was tested only against a RAM flash model | HAT-30 to HAT-34 before anything else; the default build refuses enterprise modes without a working vault |
| R40 | The HMAC peripheral computes the KEK for **any code that runs on the device**: there is no privilege separation (no TEE), so a memory-safety bug in the firmware can derive the KEK and decrypt the record. `hw-sealed` protects the flash, not a running device | HAT-34 records what is and is not reachable; Secure Boot and a small, reviewed firmware are the mitigation; a chip with a real TEE or secure element is the cure |
| R41 | SNTP is unauthenticated: a party on the network path can set the device's clock, which decides whether a TLS certificate is within its lifetime. The default server is a public pool | use an internal time source on a controlled network (`NTP_SERVER`); consider NTS if a client becomes available (G8) |
| R42 | A flash erase or write stops instruction fetch from flash for its duration, so **nothing runs** during a commit's slot write, the handle sector write and a personality reset's erases. The stall time is unmeasured; a long one can drop the BLE link or, if it exceeds 8 s, reset the chip | HAT-39 measures it; the operations are rare and attended |
| R43 | With `panic = "abort"` no `Drop` runs on a panic, so no secret is scrubbed by RAII; the handler resets the chip, and RAM is not guaranteed to be cleared by a reset. No boot-time RAM scrub exists | accept for a demo; a production design would clear the key-handling regions at boot |
| R44 | **TLS certificate validity dates are not checked.** `mbedtls-rs` checks them only if a wall clock is installed (its wall-clock hook), and the hook is **not installed**: its API was not read. The firmware does gate the session on the clock being set, so the device never starts TLS before SNTP has answered, but an expired certificate would still be accepted | install the hook with `Clock::unix_seconds` and run HAT-5 case (b); until then treat server certificate validity as not enforced |
| R45 | The `esp-radio` enterprise configuration (`EapStationConfig`, `Config::EapStation`, how certificate and key are passed, protected management frames required) is a **guess**: in esp-radio 0.17 the type was `EapClientConfig`; the 1.0 release candidate was not read in full. The enterprise path in `src/fw/wifi.rs` may not compile, and whether it enforces the WPA3-Enterprise 192-bit mode is untested | fix against the `esp-radio` documentation on the first build; HAT-20, HAT-21, HAT-24 |
| R46 | **The dependency set is unresolved.** There is no `Cargo.lock`; seven crates are `*` placeholders; `esp-radio` is a release candidate; the three firmware crates that matter most (`trouble-host`, `mbedtls-rs`, `esp-rtos`) were not read in full; `mbedtls-rs` is C code (Mbed TLS 3.x) underneath, with C's memory-safety exposure. No file in `src/fw/` has been type-checked | resolve once with network access (BUILD-AND-TEST.md); review `cargo tree -d`; run `cargo audit`; run the whole host test suite |
| R47 | The HMAC peripheral is **SHA-256 only** (CNSA 1.0 asks for SHA-384: G12), and the firmware **cannot read** whether the eFuse key block is read-protected: a board whose key was burned without read protection passes the probe and gives no protection | check `espefuse summary` for every board (HAT-30); a read-protected, write-protected key is part of the manufacturing record |
