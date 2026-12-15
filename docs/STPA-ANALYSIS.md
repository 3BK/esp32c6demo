# STAMP / STPA analysis

Method: **STPA** (System-Theoretic Process Analysis), the hazard-analysis technique built on the **STAMP**
accident model, as described in the free MIT *STPA Handbook* (Leveson and Thomas, 2018)
<https://www.mit.stamp-institute.com/get_file.php?name=STPA_Handbook.pdf>. Security is covered in the
**STPA-Sec** manner (Young and Leveson, 2013, <https://dspace.mit.edu/entities/publication/c43a36bd-46c9-4a85-8ffb-35d8764b57a3>):
instead of starting from threats, it asks which unsafe or insecure *control actions* let the system enter a
state that leads to a loss, and constrains those.

## 1. Status of this analysis

| Item | Statement |
|------|-----------|
| Who | One analyst (the assistant that wrote the package), working from the source, the contracts and the documents of this repository. Revised for 0.9.0 after a standards review (below) and a re-run of the losses, hazards, control structure and unsafe control actions for the Embassy architecture. |
| Reviewed by | Nobody yet. STPA is meant to be done by a team of security, operations and domain people; this analysis has **not been reviewed** by one and is a **first iteration for that team to correct**. |
| Verified on hardware | No. Every statement about device behaviour is either read from the code or marked as unverified. Mitigations are verified by host unit tests where they are pure logic and by hardware acceptance tests (HAT) otherwise. |
| Scope | The firmware (BLE provisioning, Wi-Fi, SNTP and HTTPS telemetry, the scheduler and its watchdog, the configuration store, the vault, the local reset button and indicator), its stored data, and the pipeline that builds it. The access point, the collector, the time source, phones and BLE client apps, the manufacturing step that burns the eFuse key, and any equipment the device might later be attached to are **environment**. |
| Output | Losses, hazards, constraints, a control structure of six controllers, 92 unsafe control actions (UCAs), 30 loss scenarios and the changes that 0.5.0 to 0.9.0 made because of them (0.6.0: enterprise Wi-Fi; 0.7.0: key store and RAII; 0.8.0: the vault; 0.9.0: the Embassy runtime, the flash store, the liveness supervisor and the clock). |
| Re-run when | a controller or control action is added or changed (a new BLE characteristic, a new button function, OTA updates, a new task), the BLE layer or the runtime is replaced, a dependency moves, the device is attached to anything that moves or switches something, or an incident or near miss occurs. |
| Standards review (0.9.0) | The control mapping of [SECURITY-AND-COMPLIANCE.md](SECURITY-AND-COMPLIANCE.md#control-mapping) and the CNSA gap register were re-run against the new runtime. What it found (a TLS date check that is not enabled, an unresolved dependency set, an SHA-256-only key derivation, a CPU that stops during flash operations, RAM that a reset does not clear, a time source that is not authenticated) is in the residual risk register as R41 to R47 and in the findings F-110 onwards of [REVIEW-FINDINGS.md](REVIEW-FINDINGS.md). |

How to read the ID scheme: `L-n` loss, `H-n` hazard, `SC-n` system-level constraint, `UCA-c.n` unsafe control
action of controller `c`, `LS-n` loss scenario, `REQ-...` requirement in
[REQUIREMENTS-TRACEABILITY.md](REQUIREMENTS-TRACEABILITY.md), `HAT-n` hardware acceptance test in
[OPERATIONS.md](OPERATIONS.md#hardware-acceptance-tests), `R-n` residual risk in
[SECURITY-AND-COMPLIANCE.md](SECURITY-AND-COMPLIANCE.md#residual-risk-register). `scripts/validate_contracts.py`
checks that every ID used here exists where it is defined.

## 2. Step 1 - purpose, losses, hazards, constraints

**Purpose of the system.** Let an authorised person commission the device once, at the device, so that it joins
the owner's Wi-Fi and reports telemetry to the owner's collector - and keep it that way until an authorised
person at the device resets it.

### Losses

| ID | Loss | Stakeholder |
|----|------|-------------|
| L-1 | Disclosure of the Wi-Fi credentials (the passphrase, or the enterprise private key and its passphrase) | network owner |
| L-2 | The device acts for someone else: it is on a network, or reports to an endpoint, that the owner did not choose | network owner, data owner |
| L-3 | The device cannot do its job: it cannot be commissioned, does not run, or cannot be recovered | operator |
| L-4 | Telemetry delivered to the owner's collector is false, or telemetry is disclosed | data owner |
| L-5 | Unauthorised or unverified firmware runs on the device | owner, vendor |
| L-6 | The device becomes a foothold on the owner's network | network owner |
| L-7 | Harm to people or equipment, if the device is ever attached to regulated or safety-related equipment (TSSA, CSA Group) | public, owner |

L-7 is outside what this demo can cause today (GPIO10 only drives an indicator, telemetry is informational). It is
kept so that the question is asked again when that changes.

### System-level hazards

| ID | Hazard (system state that, in worst-case conditions, leads to a loss) | Losses |
|----|------------------------------------------------------------------------|--------|
| H-1 | The device accepts configuration or commands from a party that is not the authorised operator | L-1, L-2, L-6 |
| H-2 | The configuration changes after commissioning without a deliberate physical reset | L-2, L-6 |
| H-3 | The device joins a network or sends telemetry to a destination other than the intended one, or at a weaker security level than intended | L-1, L-2, L-4 |
| H-4 | Secrets leave the provisioning channel (logs, BLE reads, flash, artifacts) or outlive their purpose (RAM and heap copies, a key stored where it is not protected) | L-1 |
| H-5 | The device cannot start, be commissioned, run its main function or be recovered | L-3 |
| H-6 | The device is reset, or left open for provisioning, by an unauthorised party or by accident | L-2, L-3 |
| H-7 | The device runs firmware that is unverified, tampered with, built from an unreviewed source, or built with insecure options | L-5, L-1 |
| H-8 | Telemetry is accepted as genuine although it was sent over an unprotected channel or with a wrong clock | L-4 |
| H-9 | The operator holds a wrong belief about the device state (open or locked, connected or not, secure or not) and acts on it | L-2, L-3 |
| H-10 | The stored configuration is lost, corrupted or half written (a power cut, a flash fault, a torn write), so the device runs on values nobody committed or cannot start | L-2, L-3 |

### System-level constraints

| ID | Constraint | Hazards |
|----|-----------|---------|
| SC-1 | The device must accept configuration only from a party that has authenticated over an encrypted link, and must limit repeated attempts to authenticate. | H-1 |
| SC-2 | After commissioning, the configuration must not change except by a physical action at the device that also destroys the old configuration. | H-2, H-6 |
| SC-3 | The device must join only the committed network at no less than the committed security level, and report only to the committed endpoint, over a validated TLS session with a trustworthy clock. | H-3, H-8 |
| SC-4 | Secrets must exist only where they are needed: never readable over BLE, never logged, never compiled into an image, scrubbed when no longer needed, and a private key must not be accepted where it cannot be protected at the level the owner requires. | H-4 |
| SC-5 | No input from outside may stop the device from starting or running, no task may starve the others (and if one does, the device resets), and the device must stay recoverable by a person at the device. | H-5 |
| SC-6 | Resetting and provisioning must require deliberate acts that an unauthorised party cannot perform remotely and that accident or timing cannot trigger. | H-6 |
| SC-7 | Only reviewed, reproducible, labelled builds without lab options may be flashed, and every change to a security-relevant component must be re-verified. | H-7 |
| SC-8 | Telemetry must not be sent before the clock is synchronised, and only 2xx responses count as delivery. | H-8 |
| SC-9 | The device must show the operator its real state, and the operator must be able to tell why an action was refused. | H-9 |
| SC-10 | A commit must be atomic with respect to power loss and flash faults: the previous configuration or the complete new one, never a mixture, and a stored image must be verified before it is trusted. | H-10 |

## 3. Step 2 - control structure

```mermaid
flowchart TB
    OWN["Owner / security governance<br/>(procedures, release decisions,<br/>manufacturing: the eFuse key)"]
    OP["Operator at the device"]
    CI["C5 Build and release<br/>(GitHub Actions)"]
    CLI["C1 Provisioning client<br/>(phone or laptop, BLE central)"]
    subgraph FW["Firmware on the ESP32-C6 (esp-hal + esp-rtos + one Embassy executor)"]
        GATT["C2 Provisioning controller<br/>(ble task: GATT profile + state machine,<br/>stepped commit)"]
        MAIN["C3 Connectivity controller<br/>(control, wifi, telemetry tasks:<br/>advertising, Wi-Fi, SNTP, HTTPS, status)"]
        HMI["C4 Local HMI controller<br/>(hmi task: button, indicator, reset)"]
        SUP["C6 Liveness supervisor<br/>(supervisor task + hardware watchdog)"]
    end
    STORE[("Stored configuration<br/>two flash slots + KEK handle sector")]
    VAULT["Vault<br/>(HMAC peripheral + eFuse key)"]
    LINK["BLE link"]
    WIFI["Wi-Fi association"]
    TLS["TLS session to collector"]
    IMG["Firmware image on flash"]
    LED["Indicator output"]
    BTN["BOOT button"]
    OWN --> OP
    OWN --> CI
    OWN -- "burn the eFuse key" --> VAULT
    OP --> CLI
    OP -- "press BOOT 10 s" --> BTN
    OP -- "flash image" --> IMG
    CI -- "publish artifact (CA-15)" --> IMG
    CLI -- "pair, stage, commit (CA-1..3)" --> LINK
    LINK --> GATT
    GATT -- "seal, persist, lock (CA-5)" --> STORE
    GATT --> VAULT
    GATT -- "ATT result (CA-6)" --> LINK
    STORE --> MAIN
    MAIN -- "advertise / stop (CA-7, CA-8)" --> LINK
    MAIN -- "start, reconnect (CA-9, CA-10)" --> WIFI
    MAIN -- "POST (CA-11)" --> TLS
    MAIN -- "status (CA-12)" --> LINK
    BTN --> HMI
    HMI -- "erase handle, erase store, restart (CA-13)" --> STORE
    HMI -- "blink pattern (CA-14)" --> LED
    GATT -. "reports (CA-16)" .-> SUP
    MAIN -. "reports (CA-16)" .-> SUP
    HMI -. "reports (CA-16)" .-> SUP
    SUP -- "feed or withhold (CA-16)" --> FW
    LED -. feedback .-> OP
    LINK -. "status, ATT errors" .-> CLI
    GATT -. "lock state" .-> MAIN
```

### Control actions, feedback and process models

| Controller | Control actions | Feedback it has | Process model it needs |
|------------|-----------------|-----------------|------------------------|
| C1 Provisioning client (operator) | CA-1 pair with passkey; CA-2 stage a value; CA-3 commit | status characteristic; ATT error code of each write; the serial console | whether it is talking to the right device; what has been staged; whether the device is still open |
| C2 Provisioning controller | CA-4 stage a write; CA-5 persist and lock (validate, decrypt in slices, seal, write the inactive slot, read back, write the marker); CA-6 refuse a write | link security of the connection; result of the flash write and read-back; the generation counter | state (unprovisioned, locked, faulted); what is staged and whether it changed since the commit began; whether the link is secure |
| C3 Connectivity controller | CA-7 start advertising; CA-8 stop advertising and disconnect; CA-9 start Wi-Fi; CA-10 reconnect; CA-11 POST telemetry; CA-12 publish status | pairing-guard state; Wi-Fi events; the clock (SNTP) state; HTTP status | whether provisioning is still open; whether pairing is under attack; whether time is valid |
| C4 Local HMI controller | CA-13 factory reset; CA-14 drive the indicator | button level; provisioning state | how long the button has really been held; what state to show |
| C5 Build and release (and manufacturing) | CA-15 publish an artifact; burn the eFuse key | test, audit and forbidden-dependency check results; `espefuse summary` | which source, which dependency versions and which options the build used; whether the key is read-protected |
| C6 Liveness supervisor | CA-16 feed the hardware watchdog, or withhold the feed | the last report time of each supervised task | whether every task is making progress |

## 4. Step 3 - unsafe control actions

Types: **NP** not provided, **P** provided (and unsafe), **TW** provided too early, too late or out of order,
**ST** stopped too soon or applied too long. "Resolution" names the requirement that now constrains the UCA, the
test that checks it (see the requirements matrix) and the hardware test that confirms it; **Accepted** means the
risk was reviewed and left, with the residual risk that records it.

### C1 Provisioning client (operator)

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-1.1 | CA-3 | P | The client sends `commit` while the staged values are not what the operator intended (typo, or values left by an earlier session) | H-2, H-9 | REQ-PROV-010 (staged values die with the connection), REQ-PROV-011 (readiness in the status), REQ-GATT-002 (reason codes); HAT-15. A deliberate typo-free commit still needs the operator: **Accepted** for typos, recoverable by reset (R-25) |
| UCA-1.2 | CA-1 | P | A party that does not know the passkey keeps trying to pair until it guesses it | H-1 | REQ-SEC-010 (lock-out with doubling), REQ-SEC-004 (random passkey, MITM); HAT-13; R-19 |
| UCA-1.3 | CA-1 | P | The client configures over a link that is encrypted but not authenticated (Just Works) | H-1 | REQ-SEC-004, REQ-SEC-011 (link check in the profile), REQ-SEC-012; HAT-1, HAT-2 |
| UCA-1.4 | CA-2 | ST | The client disconnects after staging and before committing, so the values are lost | H-9 | REQ-PROV-011 (status shows what is missing); the loss is intended by REQ-PROV-010; HAT-15 |
| UCA-1.5 | CA-2 | P | The client writes values larger or malformed beyond what the device can store | H-5 | REQ-PROV-004, REQ-PROV-001..003; HAT-3 |
| UCA-1.6 | CA-2 | P | The client uploads enterprise credentials that are weaker than the policy: P-256 or RSA keys, SHA-256 signatures, a key protected with AES-128 or HMAC-SHA-256, or an unencrypted key | H-3, H-4 | REQ-ENT-001, REQ-ENT-002 (refused at the commit with a named reason); HAT-23 |
| UCA-1.7 | CA-2 | P | A chunk of the chain or key is uploaded twice, lost or out of order, which corrupts the credentials | H-5, H-9 | REQ-PROV-014 (validated as a whole; the status names the problem; an empty write clears the value); HAT-23 |
| UCA-1.8 | CA-3 | P | The client commits a wrong key passphrase, or a key that does not belong to the leaf certificate | H-5 | A wrong passphrase is **refused at the commit** (ATT 154) before the KEK is used (REQ-VAULT-004; HAT-22); a key that belongs to another certificate and carries no public point is still undetectable on the device: **Accepted**, checked off-device by `scripts/check_enterprise_credentials.py`, only a factory reset recovers (R-27) |
| UCA-1.9 | CA-2 | P | The client sends the private key and its passphrase over a BLE link whose cryptography (P-256, AES-128) is weaker than the credentials | H-4 | **Accepted**: REQ-ENT-003 and R-16 (CNSA gap G2); provision in a controlled place; R-29 |
| UCA-1.10 | CA-2 | P | The client stages a Wi-Fi passphrase together with an enterprise mode, or enterprise material with a personal mode (the mode write was forgotten) | H-3, H-9 | REQ-PROV-013 (`credential-mix` in the status and at the commit); HAT-23 |
| UCA-1.11 | CA-2 | P | The operator uploads the private key believing the device protects it in hardware, when it does not | H-4, H-9 | REQ-KEY-001 (refused at the first enterprise write, ATT 156, nothing staged), REQ-KEY-002 (the level is measured, never assumed); **Accepted** residual: the stated requirement cannot be met on the ESP32-C6 (R-32); HAT-25 |
| UCA-1.12 | CA-2 | P | The client sends `kek-init` twice, or reconnects and commits without a new KEK | H-5, H-9 | REQ-VAULT-001 (a second `kek-init` is ATT 157; the KEK is a missing field, `kek` in the status, until it exists), REQ-PROV-011; HAT-27 |
| UCA-1.13 | CA-2 | P | The client uploads a key whose PBKDF2 iteration count is hostile, to stall the BLE host task | H-5 | REQ-VAULT-004 (1000 to 20000, refused when the key is uploaded, ATT 153); **Accepted** residual: the time of 20000 iterations is unmeasured (R-38); HAT-33 |
| UCA-1.14 | CA-2 | P | The client writes chunks larger than the negotiated MTU can carry, or never negotiates the MTU, so the upload fails in a way the device cannot report | H-5, H-9 | REQ-GATT-002 (a 513-byte write is refused with ATT 13), REQ-PROV-014 (an empty write clears, the status names the problem); the documentation says chunks of at most 244 bytes; HAT-19 |

### C2 Provisioning controller

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-2.1 | CA-4 | P | Stages or commits a write while the device is locked or faulted | H-2 | REQ-PROV-009 (write-once), REQ-GATT-002; HAT-11 |
| UCA-2.2 | CA-4 | P | Accepts a write on a link that is not encrypted, authenticated and 128-bit | H-1 | REQ-SEC-011, REQ-SEC-004; HAT-1 |
| UCA-2.3 | CA-5 | P | Locks although the persist failed, or although what was stored differs from what was validated | H-5, H-2 | REQ-PROV-008 (marker last), REQ-PROV-012 (read-back, marker removed on mismatch); HAT-4 |
| UCA-2.4 | CA-5 | P | Commits an inconsistent set (for example a raw hex key in WPA3 mode) | H-3, H-5 | REQ-PROV-007, REQ-PROV-008 |
| UCA-2.5 | CA-5 | TW | A commit and a factory reset interleave, leaving half-erased or half-written storage | H-5, H-6 | REQ-SEC-013 (reset takes the commit lock; storage erased before RAM is wiped); HAT-12 |
| UCA-2.6 | CA-6 | NP | Refuses a write without telling the client why | H-9 | REQ-GATT-002 (distinct ATT application codes, never values) |
| UCA-2.7 | CA-4 | P | Applies values staged in one connection to a commit made in another | H-2 | REQ-PROV-010; HAT-15 |
| UCA-2.8 | CA-4 | P | Stores a value that later makes the device fail to start | H-5 | REQ-PROV-004, REQ-PROV-006 (invalid stored data gives `fault`, not a crash) |
| UCA-2.9 | CA-5 | NP | After a reboot, does not recognise a committed device and reopens provisioning | H-2 | REQ-PROV-006, REQ-PROV-009; HAT-11 |
| UCA-2.10 | CA-4 | P | Allows a configuration value to be read back over BLE | H-4 | REQ-GATT-001 (only status is readable); validator checks the contract |
| UCA-2.11 | CA-5 | P | Commits enterprise credentials of the wrong shape: a mix, missing parts, a chain of one certificate | H-3, H-5 | REQ-PROV-013, REQ-ENT-001, REQ-ENT-002 |
| UCA-2.12 | CA-5 | P | Persists the key and its passphrase in plaintext flash | H-4 | **Accepted** for the 0.6.x and 0.7.x design only: since 0.8.0 only the sealed record is stored and the passphrase never is (REQ-ENT-003, REQ-VAULT-003); the personal passphrase is still plaintext (R-2) |
| UCA-2.13 | CA-5 | P | A value left over from an interrupted earlier commit makes the read-back, or the next boot, see a mixed configuration | H-5, H-10 | REQ-STORE-001 (the image of every commit is built from nothing in RAM and holds only known keys), REQ-STORE-002 (the previous slot is never edited); REQ-PROV-006 (mixed stored values are faulted); HAT-4, HAT-37 |
| UCA-2.14 | CA-4 | P | The commit's working memory (the 16 KiB image, the chain, the sealed record, the PBKDF2 state) exhausts the heap or a task stack | H-5 | REQ-EMB-006 (the image and the key work live on the heap, in owners that scrub them; no large stack arrays); REQ-STORE-001; the sizes are **unmeasured**: HAT-35 |
| UCA-2.15 | CA-5 | P | Persists the enterprise private key on a device without the required key store | H-4 | REQ-KEY-001 (gate at staging, at commit and at boot), REQ-KEY-002; HAT-25, HAT-26 |
| UCA-2.16 | CA-5 | P | A failed or aborted commit leaves the key, the passphrase or the marker in flash | H-4, H-5 | REQ-RAII-003 (`Transaction` removes everything it wrote, newest first, on every exit path); HAT-27 |
| UCA-2.17 | CA-4 | P | Secret copies linger in RAM or heap after use: temporaries, reallocated buffers, stack and read buffers, a second resident copy | H-4 | REQ-RAII-001, REQ-RAII-002, REQ-RAII-006; **Accepted** for copies outside the firmware's reach (R-33); HAT-28 |
| UCA-2.18 | CA-4 | ST | Staged secrets survive a BLE host reset that sends no disconnect event | H-4, H-2 | REQ-RAII-005 (`ConnectionScope` ends the connection when dropped, including on a reset or a replacement); HAT-28 |
| UCA-2.19 | CA-5 | P | Seals twice under one KEK (a retry after a failed commit), so an AES-GCM IV could repeat | H-4 | REQ-VAULT-002 (the vault refuses a second seal; a used KEK whose commit does not complete is destroyed); HAT-31 |
| UCA-2.20 | CA-4 | ST | A KEK handle outlives the connection that created it, or a reset leaves it in flash | H-4, H-6 | REQ-VAULT-002 (forgotten when the connection ends, a stale one erased at boot and in `kek-init`), REQ-VAULT-006 (a reset erases it first); HAT-27, HAT-28 |
| UCA-2.21 | CA-5 | P | Persists or logs the passphrase, the PEM or the DER of the private key | H-4 | REQ-VAULT-003 (only the sealed record is stored; the passphrase never is; the validator checks `kvstore.rs` and `EnterpriseCredentials`); HAT-26 |
| UCA-2.22 | CA-5 | TW | The software decryption at the commit holds the executor so long that the BLE link drops, the reset button is ignored or the watchdog supervisor misses its deadline | H-5 | REQ-EMB-001 (slices of `PBKDF2_SLICE_ITERATIONS` with a yield between them), REQ-VAULT-004 (iteration cap), REQ-EMB-004; **Accepted** residual: the slice time is unmeasured (R-38); HAT-33 |
| UCA-2.23 | CA-5 | P | Locks on a sealed record that does not decrypt (a vault fault, a round trip that differs) | H-5 | REQ-VAULT-002 (the round trip is compared before the lock; a failure destroys the KEK), REQ-PROV-012; HAT-31 |
| UCA-2.24 | CA-5 | P | A commit whose key was decrypted from values that were staged, cleared or wiped while the decryption ran (a write or a reset between the slices) | H-2, H-9 | REQ-EMB-002 (a generation counter moves with every change; `commit_prepared` refuses a commit whose generation moved; the personality reset makes it abandon itself); HAT-33 |
| UCA-2.25 | CA-5 | TW | The valid marker of a slot is written before the image is complete and verified, so a power cut leaves a half-written image that a boot reads as the configuration | H-10, H-5 | REQ-STORE-002 (the marker is written last, after a read-back and a check through the boot path; tested with power loss at every operation); HAT-37 |
| UCA-2.26 | CA-5 | P | A damaged or torn slot is read as a valid configuration, or the older of two valid slots is used | H-10, H-3 | REQ-STORE-003 (CRC-32, the newest valid slot wins, two damaged slots open as unprovisioned); **Accepted**: a CRC does not authenticate, and anyone with physical access can write a valid slot (R-14); HAT-37 |
| UCA-2.27 | CA-5 | P | The KEK handle is written to flash before the KEK has encrypted, or a handle that was written is kept after the commit failed | H-4, H-5 | REQ-VAULT-007 (the handle reaches flash only when the KEK has encrypted; a failed persist destroys it); REQ-VAULT-002; HAT-27 |

### C3 Connectivity controller (main loop)

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-3.1 | CA-7 | P | Advertises, or leaves a BLE connection open, while the device is locked | H-1, H-2 | REQ-SEC-009 (advertising only while unprovisioned; connections terminated); HAT-11 |
| UCA-3.2 | CA-8 | TW | Stops advertising too late after a commit (up to 5 s in 0.4.0) | H-1 | REQ-SEC-009 (decision every 500 ms); HAT-11 |
| UCA-3.3 | CA-7 | P | Keeps advertising during repeated failed pairing attempts | H-1 | REQ-SEC-010; HAT-13 |
| UCA-3.4 | CA-7 | NP | Does not advertise, or advertises without name or service UUID, so the device cannot be commissioned | H-5 | REQ-GATT-001 (the UUID is in the advertisement, the name in the scan response); HAT-18; R-21 |
| UCA-3.5 | CA-9 | P | Starts Wi-Fi at a weaker security level than committed | H-3 | REQ-SEC-002, REQ-PROV-007; HAT-10 |
| UCA-3.6 | CA-10 | P | Retries the Wi-Fi connection at full speed for ever (wrong passphrase, absent access point) | H-5 | REQ-REL-001 (exponential back-off); HAT-16 |
| UCA-3.7 | CA-9 | ST | Keeps Wi-Fi running with the old credentials after a personality reset wiped them | H-6 | REQ-SEC-013 (the reset asks the Wi-Fi task to leave the access point before the chip restarts); HAT-12 |
| UCA-3.8 | CA-11 | TW | Posts telemetry over HTTPS before the clock is synchronised | H-8 | REQ-SEC-003; HAT-6 |
| UCA-3.9 | CA-11 | P | Posts telemetry in clear text or to another host because the HTTP exchange followed a redirect | H-3, H-8 | REQ-SEC-005 (HTTPS only, the status line is read and a redirect is a failure), REQ-CRY-001; HAT-5 (case e); **Accepted** until the hardware test (R-20) |
| UCA-3.10 | CA-11 | P | Counts any HTTP status as delivered | H-8 | REQ-TEL-002 |
| UCA-3.11 | CA-12 | P | Publishes a status that does not match the real state | H-9 | REQ-STA-001, REQ-PROV-011 |
| UCA-3.12 | CA-12 | P | Writes secrets (passphrase, URL tokens, passkey) to the log | H-4 | REQ-SEC-001 (redaction; passkey on the console only) |
| UCA-3.13 | CA-11 | ST | A slow operation in one task (a Wi-Fi connect, a POST, a flash write) keeps the other tasks from running for many seconds | H-5, H-9 | REQ-EMB-001, REQ-EMB-004 (every task reports, the watchdog resets a stuck chip); the reset and the indicator are their own task (REQ-SEC-014); **Accepted** for status freshness during a flash write (R-24, R-42) |
| UCA-3.14 | CA-9 | P | Starts enterprise Wi-Fi without validating the RADIUS server because no CA was installed | H-3 | REQ-ENT-001 (at least two certificates), REQ-ENT-004 (every certificate after the leaf is a trust anchor); HAT-21 |
| UCA-3.15 | CA-9 | P | In `wpa3-enterprise` mode accepts a WPA2-Enterprise access point | H-3 | REQ-ENT-004, REQ-SEC-002; HAT-21 (unverified, R-31) |
| UCA-3.16 | CA-9 | P | Accepts an expired or not-yet-valid RADIUS server certificate because there is no trusted time before the association | H-3 | **Accepted**: R-28; HAT-24 |
| UCA-3.17 | CA-9 | ST | The software P-384 handshake inside the radio driver is not sliced, starves the other tasks, the supervisor's deadline passes and the device resets in a loop | H-5 | REQ-ENT-004, REQ-EMB-004; R-31; HAT-24, HAT-36 |
| UCA-3.18 | CA-9 | P | Installs the credentials in the radio driver again on every retry, so copies accumulate until the heap is exhausted | H-5 | REQ-RAII-004 (one Wi-Fi task owns the session; the driver is configured once per boot, unverified); R-45; HAT-28, HAT-35 |
| UCA-3.19 | CA-9 | ST | The credentials stay in the radio driver after the station stopped or the configuration was wiped | H-6, H-4 | REQ-RAII-004 (the explicit stop protocol, then a chip restart); **Accepted** for the driver's own copies (R-33); HAT-28 |
| UCA-3.20 | CA-9 | P | The private key is held in firmware-visible RAM for as long as Wi-Fi runs | H-4 | **Accepted**: the supplicant has no API for a key it does not hold (R-32, R-33); one copy kept (REQ-RAII-006) |
| UCA-3.21 | CA-9 | P | The key-store level is over-reported: the configuration says protected, the device is not | H-4 | REQ-KEY-002 (measured by a vault probe, fails closed); **Accepted** residual: the probe cannot see the read protection of the eFuse key or the debug state (R-34, R-36, R-47); HAT-29, HAT-30 |
| UCA-3.22 | CA-9 | P | Starts Wi-Fi with an enterprise record that cannot be opened (the handle is gone, the eFuse key is unusable) | H-5 | REQ-VAULT-005 (verified at boot: the device is `fault`; opened again for every session start); HAT-31 |
| UCA-3.23 | CA-9 | P | Any code running on the device can derive the KEK and decrypt the sealed key | H-4 | **Accepted**: the HMAC peripheral has no caller check and there is no privilege separation (R-40); HAT-34 |
| UCA-3.24 | CA-9 | P | A task never awaits (a blocking driver call, a CPU-bound loop, an endless retry) and silently stops the BLE host, the reset button, the status and the telemetry on the single cooperative executor | H-5, H-6 | REQ-EMB-001 (no task computes or blocks longer than a slice), REQ-EMB-004 (every task reports; the supervisor withholds the watchdog feed; the chip resets); HAT-36 |
| UCA-3.25 | CA-11 | P | Sets the clock from a garbage or hostile SNTP answer, so certificate lifetimes are judged against a false time | H-8, H-3 | REQ-EMB-005 (mode, version, stratum and timestamp checks; nothing before 2020); **Accepted** for an attacker who answers well: SNTP is unauthenticated (R-41, G8); HAT-38 |
| UCA-3.26 | CA-11 | P | Accepts a server certificate outside its validity dates because the TLS library does not check them unless a wall clock is installed | H-3, H-8 | REQ-SEC-003 (no session before the clock is set); **Accepted** until the hook is installed: the date check is **off** (R-44); HAT-5 (case b), HAT-38 |
| UCA-3.27 | CA-11 | ST | A flash erase or write stops the CPU long enough to drop the BLE link or miss the watchdog | H-5 | REQ-STORE-002 (flash operations only in a commit and a reset, both attended); **Accepted** residual: the stall time is unmeasured (R-42); HAT-39 |
| UCA-3.28 | CA-9 | P | The heap is exhausted under BLE, Wi-Fi, TLS and a commit at once; the allocation failure panics and the chip resets, possibly in a loop | H-5 | REQ-EMB-006 (one lock order, work buffers owned and scrubbed); `panic = "abort"` with a resetting handler (R-43); the sizes are **unmeasured**: HAT-35 |

### C4 Local HMI controller

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-4.1 | CA-13 | NP | A deliberate 10 s hold does not reset the device because the sampling loop is blocked | H-5 | REQ-SEC-014 (own 100 ms task); HAT-14 |
| UCA-4.2 | CA-13 | P | A tap, contact bounce or a stalled loop is counted as a long hold | H-6 | REQ-SEC-008 (10 s, per-sample credit cap); HAT-12 |
| UCA-4.3 | CA-13 | P | The device restarts while the button is still held, so the ROM download mode starts instead of the firmware | H-5 | REQ-SEC-008 (wait for release); HAT-12 |
| UCA-4.4 | CA-13 | TW | Storage is erased but the old configuration keeps being used from RAM | H-6 | REQ-SEC-013; HAT-12 |
| UCA-4.5 | CA-14 | NP | The operator cannot see whether the device is open, locked or faulted | H-9 | REQ-HMI-001 (blink pattern per state); HAT-17 |
| UCA-4.6 | CA-14 | P | The indicator output sits on a pin that is read at reset, so an attached load changes how the chip boots | H-5 | REQ-HMI-002 (GPIO10, not a strapping or JTAG pin); HAT-17 |
| UCA-4.7 | CA-13 | P | Anyone with physical access wipes or re-provisions the device | H-6 | **Accepted** by design (T10): physical access is the control; R-14 |
| UCA-4.8 | CA-13 | NP | A reset erases the store but leaves the KEK handle in flash, or destroys the handle and leaves a record nothing can open | H-6, H-4 | REQ-VAULT-006 (the handle is erased first; an erase that then fails leaves a faulted device and the reset is held again); HAT-28, HAT-37 |
| UCA-4.9 | CA-13 | TW | Power is lost, or the chip resets, between destroying the handle and erasing the store, or the reset runs while a commit is writing | H-5, H-10 | REQ-VAULT-006 (handle first, so the worst case is a `fault` device that the next reset recovers), REQ-SEC-013 (the reset asks a commit to stop and takes the locks), REQ-STORE-002; HAT-12, HAT-37 |

### C5 Build and release

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-5.1 | CA-15 | P | Publishes an artifact from an unreviewed pull request that looks like a release | H-7 | REQ-BLD-006 (artifact named with the commit, build record says the event); HAT-8; R-26 |
| UCA-5.2 | CA-15 | P | Publishes a build with `insecure-lab` | H-7 | REQ-BLD-002 (the validator checks the release command) |
| UCA-5.3 | CA-15 | NP | Does not notice that an ESP-IDF, FreeRTOS or NimBLE crate has entered the firmware's dependency graph (a transitive dependency) | H-7, H-1 | REQ-BLD-004 (the forbidden-dependency check of the firmware job) |
| UCA-5.4 | CA-15 | P | Ships a dependency with a known vulnerability | H-7 | REQ-BLD-001 (`cargo-audit`, locked versions) |
| UCA-5.5 | CA-15 | TW | Replaces the BLE layer, the runtime or another security-relevant component without re-verifying it | H-1, H-5 | REQ-BLD-005 (rules in a tested profile, one adapter file, written gates), HAT-9; R-22, R-46 |
| UCA-5.6 | CA-15 | NP | Does not notice that the library no longer builds on the host (it must be `no_std` Rust with no ESP crate) | H-7 | REQ-BLD-007 (the host-tests job), REQ-BLD-002 (the validator checks the library for ESP, FreeRTOS and NimBLE identifiers) |
| UCA-5.7 | CA-15 | P | Ships stale files or secrets: copies of old tests at the repository root, a private key in a source file | H-7, H-4 | REQ-BLD-008 (validator hygiene checks) |
| UCA-5.8 | CA-15 | P | Builds with an unresolved or moving dependency set (no lock file, `*` requirements, a release candidate, two versions of one HAL crate) | H-7 | REQ-BLD-003 (CI builds with `--locked` and fails without `Cargo.lock`); **Accepted** until the lock file exists (R-46) |
| UCA-5.9 | CA-15 | P | Ships memory-unsafe C code that is hidden under a Rust API (Mbed TLS under `mbedtls-rs`) without anyone having decided it | H-7, H-1 | **Accepted**: stated in the architecture and the risk register (R-46); `cargo audit` covers Rust advisories only |
| UCA-5.10 | CA-15 | P | Ships the placeholder collector CA, so no TLS session can ever succeed (a silent loss of telemetry), or a wrong CA that widens trust | H-3, H-5 | The placeholder fails closed; R-4; the validator checks that the file is a placeholder or a certificate; HAT-5 |
| UCA-5.11 | CA-15 | P | The eFuse HMAC key is burned without read protection, shared across boards, or not at all, and the firmware cannot tell | H-4 | **Accepted**: the firmware can check the key purpose through the peripheral but not the read protection (R-35, R-47); HAT-29, HAT-30 record it per board |

### C6 Liveness supervisor

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-6.1 | CA-16 | P | Feeds the hardware watchdog while a task is stuck (a task that reports from a loop that makes no progress, or a stale report) | H-5 | REQ-EMB-004 (every task reports on every pass, including while it waits for a slow operation; a task silent for the deadline stops the feeding); HAT-36 |
| UCA-6.2 | CA-16 | NP | Does not feed the watchdog although every task is alive (a long flash erase, a slow handshake), so the device resets in the middle of a commit or a reset | H-5, H-10 | REQ-EMB-004 (the 5 s deadline is shorter than the 8 s watchdog, and a task reports at least once a second while waiting); REQ-STORE-002 (a reset in a commit leaves the previous configuration); **Accepted** residual: flash stalls are unmeasured (R-42); HAT-36, HAT-39 |
| UCA-6.3 | CA-16 | TW | The deadline plus the watchdog timeout is so long that a stuck device stays unresponsive for the better part of a minute, and the operator concludes it is broken | H-9, H-5 | REQ-EMB-004 (a silent task is reset within about 14 s; a task that never awaits within 8 s); the constants are tied together by a test; HAT-36 |

## 5. Step 4 - loss scenarios

Each scenario names the UCA, the causal factors found by walking the control loop (controller, process model,
algorithm, feedback, actuator, communication), and what stops it.

| ID | UCA | Scenario and causal factors | What stops it |
|----|-----|-----------------------------|---------------|
| LS-1 | UCA-1.2, UCA-3.3 | A party in radio range pairs repeatedly. *Process model:* the device does not know it is being attacked. *Algorithm:* 0.4.0 used one passkey for the whole boot and imposed no limit. *Feedback:* nothing counts failed attempts. Whether `trouble-host` enforces the Security Manager's repeated-attempts delay was **not verified**. | `PairingGuard`: 5 consecutive failed sessions stop advertising for 60 s, doubling to 15 min; the passkey is rotated; a reboot clears the counters (REQ-SEC-010). |
| LS-2 | UCA-1.1, UCA-2.7 | One person stages the SSID and URL and walks away; later another connection commits. *Process model:* the commit assumes that what is staged was entered by the person now committing. *Algorithm:* staged values lived in RAM until reboot. | Staged values are discarded when a connection starts and when it ends (REQ-PROV-010); the status shows what is missing (REQ-PROV-011). |
| LS-3 | UCA-4.1, UCA-3.13 | The collector hangs. Each POST blocks the main loop for its timeout. 0.4.0 read the button once per loop iteration and credited at most 1 s per sample, so a real 10 s hold needed about 100 s. *Feedback:* the owner concludes the reset is broken. | A separate task samples the button every 100 ms (REQ-SEC-014); the unit test shows 100 samples reach the threshold. |
| LS-4 | UCA-2.5, UCA-4.4 | The button is held while a commit is being written. *Communication:* the two actions do not coordinate; 0.4.0's reset did not take the commit lock and left the old configuration in RAM for up to 30 s. | Reset takes the same lock, erases storage first, then wipes RAM; the main loop stops Wi-Fi when the configuration is gone (REQ-SEC-013). |
| LS-5 | UCA-2.3 | A flash write reports success but stores a short or wrong value. *Feedback:* nothing reads the data back, so the device locks onto a configuration that will not load. | Read-back and comparison before the lock; the marker is never written if they differ (REQ-PROV-012, REQ-STORE-002). A fault that the flash driver itself hides is not detectable (R-23). |
| LS-6 | UCA-3.6 | A wrong passphrase is committed. *Algorithm:* reconnect every 5 s for ever, which an access point may treat as an attack and which keeps the radio busy. | Exponential back-off 5 s to 5 min (REQ-REL-001). The operator still has to reset to correct the passphrase (by design). |
| LS-7 | UCA-3.9 | A collector or an on-path party answers the POST with a redirect to an `http://` URL. *Process model:* the device believes the destination is the committed one. *Algorithm:* the HTTPS client reads only the status line and treats a redirect as a failure (by inspection, not yet shown on hardware). | Contract: the collector must not redirect; HAT-5 case (e) observes whether a cleartext request ever leaves the device. **Unverified**, therefore listed as R-20. |
| LS-8 | UCA-5.1 | A pull-request build produces an artifact named like a release; someone flashes it. *Process model:* the artifact does not say where it came from. | The artifact is named with the commit, the build record states the triggering event, and the documentation says to flash only artifacts of a push to the protected `main` branch (REQ-BLD-006). |
| LS-9 | UCA-3.4 | 0.8.0's default adapter put a 12-character name and a 128-bit UUID into one legacy payload, which needed 32 of the 31 bytes it has. *Algorithm:* the original combined payload. | The advertisement carries the flags and the UUID (21 bytes), the scan response the complete name (14 bytes); HAT-18 shows what a scanner sees (a scanner that does not ask for the scan response may show only the UUID). The adapter is **unverified** (R-21, R-46). |
| LS-10 | UCA-4.6 | 0.4.0 drove GPIO4, which pin guides list as a strapping pin (and a JTAG pin). A load or probe on it can change the boot configuration. | The indicator moved to GPIO10, and a unit test keeps it out of the strapping, JTAG, USB and flash pin sets (REQ-HMI-002). The pin lists come from third-party guides and should be checked against the ESP32-C6 datasheet. |
| LS-11 | UCA-3.1, UCA-3.2 | A client is connected when the commit locks the device. *Algorithm:* 0.4.0 stopped advertising at the next 5 s cycle and left the connection alone. | Decision every 500 ms; every later write is refused anyway (REQ-SEC-009, REQ-PROV-009); the connection may stay open, which HAT-11 records. |
| LS-12 | UCA-1.7 | A BLE client times out on a write of the chain and repeats it; the first write had arrived, so the chunk is appended twice. *Process model:* the client treats a write as idempotent. *Algorithm:* chunks are appended. *Feedback:* nothing says the chain is corrupt until it is complete. | The status shows `unprovisioned:invalid:pem-format` once the data is complete, an empty write clears the value, and the corrected upload reaches `ready`; the commit refuses a corrupt chain and stores nothing (REQ-PROV-014, REQ-ENT-001). |
| LS-13 | UCA-1.8 | The operator enters the passphrase of an older key. The device cannot decrypt, so it stores the values and locks; the association never succeeds and the status stays `connecting`. *Feedback:* nothing on the device distinguishes this from an unreachable access point. | `scripts/check_enterprise_credentials.py` decrypts the key and compares it with the leaf certificate before the upload (REQ-ENT-002); otherwise only a factory reset recovers (accepted, R-27; HAT-22 records what the log shows). |
| LS-14 | UCA-3.14, UCA-3.15 | An attacker runs an access point and a RADIUS server for the same SSID. If the device did not validate the server certificate, or accepted a WPA2-Enterprise access point in `wpa3-enterprise` mode, it would present its client certificate to the attacker. | The chain must contain an issuing CA, which is always installed as trust anchor; WPA3-Enterprise 192-bit requires protected management frames and Suite-B ciphers (REQ-ENT-001, REQ-ENT-004). Unverified until HAT-21 (R-31); the expiry of the server certificate is not checked (R-28). |
| LS-15 | UCA-3.17, UCA-3.18, UCA-2.14 | The EAP-TLS handshake runs P-384 in software next to the BLE stack and the TLS library: one long computation inside the radio driver starves the other tasks, the supervisor's deadline passes and the chip resets in a loop; or a start that is retried every cycle leaks a copy of the credentials; or the commit's working buffers exhaust the heap. | The radio driver is configured once per boot and the key buffers are heap owners that scrub (REQ-ENT-003, REQ-ENT-004, REQ-RAII-004); the supervisor makes a stuck chip reset instead of hang (REQ-EMB-004); the handshake time and the heap are **measured by hand** (HAT-20, HAT-24, HAT-35); unverified (R-31, R-45). |
| LS-16 | UCA-1.11, UCA-2.15 | An operator uploads an enterprise key to a development board. In 0.6.0 the key and its passphrase went into plaintext NVS without a word; a flash dump gives both. *Process model:* the operator assumes the device protects what it accepts. *Feedback:* nothing says otherwise. | The device measures its key store (REQ-KEY-002) and refuses at the first enterprise write (ATT 156) when it is below what the build requires; the weaker level is an explicit Cargo feature (REQ-KEY-001, REQ-KEY-003). |
| LS-17 | UCA-2.16 | A power cut or a read-back mismatch after the key blob was written but before the marker. 0.6.0 then left the key and its passphrase in NVS ("stray values, ignored") with no marker. *Algorithm:* cleanup was a single `remove` of the marker. | `Transaction` removes every key the commit wrote, marker first, whatever ended the commit (REQ-RAII-003); the test store injects a failure at every write. |
| LS-18 | UCA-2.17, UCA-2.18 | Chunked uploads grew a `String` that reallocated and left stale partial copies of the key in the heap; `normalize_pem` made an unscrubbed copy; NVS read buffers were dropped unscrubbed; the main loop cloned the whole configuration, key included, every 500 ms; the shared state kept a copy for ever. | `SecretString` never reallocates and scrubs, `normalize_pem_secret`, `SecretBuf`, `ScrubOnDrop`, no per-loop clone, the shared copy released after the session starts (REQ-RAII-001, -002, -006). |
| LS-19 | UCA-3.19, UCA-3.20, UCA-3.21 | A personality reset while Wi-Fi is connected. 0.6.0 had leaked the supplicant's buffers on purpose and kept two global once-flags, so credentials outlived the configuration. The key is in RAM for as long as Wi-Fi runs because the radio driver needs it. | The reset asks the Wi-Fi task to leave the access point, waits for it to say so, then restarts the chip, which is the only way the credentials in the driver can go (REQ-RAII-004); the residual exposure is recorded (R-32, R-33); HAT-28. |
| LS-20 | UCA-2.19, UCA-1.12 | A commit fails after the seal (a flash error) and the client retries. The same KEK would now encrypt a second, possibly different, key: an IV repeat breaks AES-GCM. _Process model:_ the commit assumed the KEK was fresh. | The failed commit destroys the used KEK, the vault refuses a second seal, and a retry needs a new `kek-init` (REQ-VAULT-002); the retry's IV differs from the first (tests/vault_flow.rs). |
| LS-21 | UCA-2.20, UCA-4.8 | A crash, a power loss, a disconnect or a reset leaves a KEK handle in flash or RAM that nothing remembers; a later session reuses it. _Feedback:_ nothing says a handle exists. | A handle dies with its connection, a stale one is erased at boot and by `kek-init`, a reset erases it first (REQ-VAULT-002, REQ-VAULT-006). |
| LS-22 | UCA-2.22, UCA-1.13 | A key with a high iteration count, or a normal one on a slow core, keeps the executor in software SHA-512 for seconds; the connection supervision timeout, the reset button or the watchdog supervisor fails in the middle of the commit. | The count is capped and refused at upload (REQ-VAULT-004); the decryption runs in slices with a yield between them (REQ-EMB-001); the real slice time is measured by HAT-33 (R-38). |
| LS-23 | UCA-3.24, UCA-6.1, UCA-6.2, UCA-6.3 | A task blocks inside a driver call or loops without awaiting. *Process model:* every other task believes the executor is running them; nothing crashes. *Feedback:* the button, the indicator, the BLE link and the status all go silent, so the operator concludes the device is dead. | Every task reports on every pass and while waiting; the supervisor withholds the watchdog feed when one has not reported for 5 s and the 8 s watchdog resets the chip (REQ-EMB-004); if the executor itself is stuck the supervisor does not run and the watchdog expires all the same. A reset during a commit leaves the previous configuration (REQ-STORE-002). HAT-36. |
| LS-24 | UCA-2.25, UCA-2.26, UCA-4.9, UCA-3.27 | The power fails, or the watchdog fires, between two flash operations of a commit or of a personality reset. *Algorithm:* an image written in place would be half old and half new; a marker written first would bless it. | The image goes to the inactive slot, is read back and checked, and only then gets its valid marker; the newest valid slot wins and a CRC mismatch is ignored (REQ-STORE-002, REQ-STORE-003); the reset erases the handle first, so the worst case is a `fault` device that the next reset recovers. Tested with power loss at every flash operation on a RAM flash; HAT-37 does it on the chip. |
| LS-25 | UCA-2.24 | The key is being decrypted in slices; another write, or a reset, arrives in between. *Process model:* the commit assumes that what it validated is still what is staged. | A generation counter moves with every change; `commit_prepared` refuses a commit whose generation moved; the reset makes a commit in progress abandon itself (REQ-EMB-002). |
| LS-26 | UCA-3.25, UCA-3.26 | The device is on a network whose NTP answers are false, or on none; or the TLS library does not check dates. *Process model:* the device believes a certificate is valid because the library said so. *Algorithm:* `mbedtls-rs` checks dates only when a wall clock is installed. | No TLS session until SNTP has answered; garbage answers are refused (REQ-EMB-005); the hook that gives the TLS library the date is **not installed** and the date check is off (R-44); SNTP is unauthenticated (R-41). HAT-38, HAT-5 case (b). |
| LS-27 | UCA-5.8, UCA-5.9 | The dependency set is not resolved: a `*` requirement moves between two builds, two versions of one HAL crate appear, a release candidate changes, or a transitive C library carries a memory-safety bug. | CI builds with `--locked` and fails without `Cargo.lock`; a forbidden-dependency check; `cargo audit`; `cargo tree -d` (REQ-BLD-003, REQ-BLD-004). The lock file does not exist yet (R-46). |
| LS-28 | UCA-1.14 | A client uploads the chain in 512-byte writes without negotiating an MTU. *Feedback:* the link layer drops the write and the device never sees it, so it cannot report anything. | The documentation says to negotiate the MTU and send chunks of at most 244 bytes; a write above 512 bytes is refused with ATT 13 (REQ-GATT-002); HAT-19. |
| LS-29 | UCA-5.11, UCA-3.23, UCA-2.27 | The eFuse HMAC key is burned without read protection, or one key is burned into a whole batch of boards. *Feedback:* the probe passes either way. A dump of one board's key block, or code running on one board, then opens the sealed records of the others. | The firmware cannot see the read protection (R-47); `espefuse summary` per board and a manufacturing record (HAT-30); a per-board key, decided by the owner (R-35). Code on the device can always derive the KEK (R-40). |
| LS-30 | UCA-3.28, UCA-2.14 | BLE, an enterprise Wi-Fi association, a TLS POST and a commit all want heap at once; an allocation fails, `panic = "abort"` resets the chip, the sequence repeats. | The sizes are stated in `fw/boot.rs`, one lock order keeps the work serial (REQ-EMB-006); the sizes are **not measured** (HAT-35); a reset loop is visible to the operator as a silent device (UCA-6.3). |

## 6. What changed because of this analysis

| # | Finding | Change in 0.5.0 | Requirement | Tests |
|---|---------|-----------------|-------------|-------|
| 1 | LS-1 | pairing lock-out and passkey rotation; one connection at a time | REQ-SEC-010 | `req_sec_010_*`; HAT-13 |
| 2 | LS-2 | staged values cleared when a connection starts or ends; readiness in the status | REQ-PROV-010, REQ-PROV-011 | `req_prov_010_*`, `req_prov_011_*`, `req_sta_001_*`; HAT-15 |
| 3 | LS-3 | dedicated HMI task for button and indicator | REQ-SEC-014 | `req_sec_014_*`; HAT-14 |
| 4 | LS-4 | reset serialised with commit; RAM wiped; Wi-Fi stopped | REQ-SEC-013 | `req_sec_013_*`; HAT-12 |
| 5 | LS-5 | read-back before locking | REQ-PROV-012 | `req_prov_012_*`; HAT-4 |
| 6 | LS-6 | reconnect back-off | REQ-REL-001 | `req_rel_001_*`; HAT-16 |
| 7 | UCA-1.3, UCA-2.2 | link security re-checked in the profile; no bonding and no persisted bonds | REQ-SEC-011, REQ-SEC-012 | `req_sec_011_*`; HAT-2 |
| 8 | UCA-2.6 | ATT error codes say why a write was refused | REQ-GATT-002 | `req_gatt_002_*` |
| 9 | UCA-4.5 | indicator pattern per state | REQ-HMI-001 | `req_hmi_001_*`; HAT-17 |
| 10 | LS-10 | indicator on a non-strapping pin | REQ-HMI-002 | `req_hmi_002_*`; HAT-17 |
| 11 | UCA-5.1, UCA-5.2 | artifact labelling; experimental adapter built but never uploaded | REQ-BLD-005, REQ-BLD-006 | `validate_contracts.py` |
| 12 | UCA-5.5 | BLE layer moved behind a tested profile and a one-file adapter | REQ-GATT-001..003, REQ-BLD-005 | `req_gatt_*`; HAT-19 |
| 13 | LS-12, UCA-1.7 | chunked upload semantics (append, empty write clears), whole-value validation at the commit | REQ-PROV-014 | req_prov_014_*; HAT-23 |
| 14 | UCA-1.6, UCA-2.11 | P-384 / ECDSA-SHA-384 chain rules and PBES2 AES-256 key rules, each refusal named | REQ-ENT-001, REQ-ENT-002 | req_ent_001_*, req_ent_002_*; HAT-23 |
| 15 | UCA-1.8, LS-13 | off-device pre-flight check of the passphrase and the key/certificate match | REQ-ENT-002 | `scripts/check_enterprise_credentials.py` (the validator keeps its rules in step); HAT-22 |
| 16 | UCA-1.10 | credentials must match the mode (`credential-mix`) | REQ-PROV-013 | req_prov_013_*, req_sta_001_*; HAT-23 |
| 17 | UCA-3.14 to UCA-3.18, UCA-2.14, UCA-2.13 | trust anchors, Suite-B and PMF, watchdog, set-up once per boot, heap buffers, stale keys removed before the marker | REQ-ENT-003, REQ-ENT-004, REQ-PROV-012 | req_ent_003_*, req_ent_004_*; HAT-21, HAT-24 |
| 18 | UCA-5.6, UCA-5.7 | the library must build on the host without any ESP crate (the validator checks it); stray root files; private-key armour | REQ-BLD-002, REQ-BLD-007, REQ-BLD-008 | `validate_contracts.py` |
| 19 | LS-16, UCA-1.11, UCA-2.15, UCA-3.21 | key-store policy gate with levels, per-build requirement, fail-closed measurement; enterprise modes refused by default on the ESP32-C6 | REQ-KEY-001, REQ-KEY-002, REQ-KEY-003 | req_key_*; HAT-25, HAT-26, HAT-29 |
| 20 | LS-17, UCA-2.16 | commit as a `Transaction` with RAII rollback | REQ-RAII-003 | req_raii_003_*; HAT-27 |
| 21 | LS-18, UCA-2.17 | `SecretString`, scrub guards, `normalize_pem_secret`, no per-loop clone, shared copy released | REQ-RAII-001, REQ-RAII-002, REQ-RAII-006 | req_raii_001_*, req_raii_002_*, req_raii_006_*; HAT-28 |
| 22 | LS-19, UCA-3.19, UCA-2.18 | the explicit Wi-Fi stop protocol, `ConnectionScope` and GPIO driver ownership as RAII owners (0.9.0 replaced the 0.7.0 `WifiSession` and `SupplicantCredentials`) | REQ-RAII-004, REQ-RAII-005 | HAT-28 |
| 23 | LS-20, UCA-2.19, UCA-2.23 | the vault: one encryption per KEK, a round trip before the lock, a used KEK destroyed when its commit fails | REQ-VAULT-002 | HAT-31 |
| 24 | LS-21, UCA-2.20, UCA-4.8 | a KEK that lives for one connection; stale KEKs destroyed; the reset destroys the KEK first | REQ-VAULT-002, REQ-VAULT-006 | HAT-27, HAT-28 |
| 25 | UCA-1.8, UCA-2.21, UCA-1.13, LS-22 | the key is decrypted at the commit and only a sealed record is stored; a wrong passphrase is refused; the iteration count is capped | REQ-VAULT-003, REQ-VAULT-004 | HAT-22, HAT-26, HAT-33 |
| 26 | UCA-3.22 | the sealed key is opened for every session and verified at boot | REQ-VAULT-005 | HAT-31 |
| 27 | UCA-2.22, UCA-2.24, UCA-3.24, LS-22, LS-25 | **0.9.0:** the commit is a resumable state machine with a yield between slices and a generation counter; the BLE adapter asks the profile for a write plan | REQ-EMB-001, REQ-EMB-002, REQ-EMB-003 | req_emb_001_*, req_emb_002_*, req_emb_003_*; HAT-33 |
| 28 | UCA-3.24, UCA-6.1 to UCA-6.3, LS-23 | **0.9.0:** task liveness and a supervisor that feeds the hardware watchdog only while every task reports | REQ-EMB-004 | req_emb_004_*; HAT-36 |
| 29 | UCA-2.25, UCA-2.26, UCA-4.9, LS-24 | **0.9.0:** the two-slot flash store with the marker last, a CRC and power-loss injection tests (replaces NVS) | REQ-STORE-001 to REQ-STORE-004 | req_store_*; HAT-37 |
| 30 | UCA-3.25, UCA-3.26, LS-26 | **0.9.0:** an explicit clock, checks on the SNTP answer, the gate before TLS; the TLS date check recorded as **not enabled** | REQ-EMB-005, REQ-SEC-003 | req_emb_005_*; HAT-38, HAT-5 |
| 31 | UCA-2.27, UCA-3.23, LS-29 | **0.9.0:** the eFuse-rooted vault replaces the TEE vault: the KEK derived by the HMAC peripheral, its handle in its own sector, written only after the KEK has encrypted | REQ-VAULT-007 | req_vault_007_*; HAT-30, HAT-34 |
| 32 | UCA-5.3, UCA-5.8, UCA-5.9, LS-27 | **0.9.0:** a lock-file job, `--locked` builds, a forbidden-dependency check; the unresolved set recorded as a risk | REQ-BLD-003, REQ-BLD-004 | `validate_contracts.py` |
| 33 | UCA-1.14, LS-28 | **0.9.0:** MTU and chunk guidance; a write above 512 bytes is refused | REQ-GATT-002, REQ-PROV-014 | HAT-19 |
| 34 | UCA-3.28, LS-30 | **0.9.0:** one lock order and heap-owned work buffers; the heap sizes stated, not measured | REQ-EMB-006 | HAT-35 |

### The runtime decision seen as a control problem

STPA's advice for a security-relevant change is to change one controller at a time, behind constraints that do not
move (UCA-5.5). 0.9.0 does the opposite: it replaced the whole runtime at once (ESP-IDF, FreeRTOS, NimBLE, NVS and
the TEE vault gave way to `esp-hal`, `esp-rtos`, Embassy, `trouble-host`, a flash store and an eFuse-rooted vault)
because the requirement said "use Embassy, not FreeRTOS", and none of the old controllers could be kept. What
holds the constraints still is that **every rule stayed in the library**, which has no hardware dependency and is
tested on the host: the validation, the lifecycle, the GATT profile, the stepped commit, the liveness logic and the
store. The firmware files are wiring, each states what was not verified, and nothing may be flashed to a field
device before the gates G1 to G5 of [BLE-LAYER.md](BLE-LAYER.md#gates-before-anything-is-flashed-to-a-field-device)
and the hardware acceptance tests HAT-1 to HAT-39 have passed. That is a weaker position than one controller at a
time, and R-46 records it.

## 7. Not resolved (accepted or open)

| Item | Why it remains | Where tracked |
|------|----------------|---------------|
| Typos committed by the operator | Recoverable by a physical reset; a confirmation protocol would need a client-side hash that this package cannot test | R-25 |
| Physical access wipes the device | By design; the lock is a *remote* control | R-14 |
| Brute-force lock-out can be used to deny commissioning for a while | Needs radio proximity; a reboot clears it | R-19 |
| Redirect behaviour of the HTTPS client | By inspection only | R-20 |
| The BLE adapter and the whole firmware layer are unverified | Never compiled or run; one adapter, one set of names that may be wrong | R-21, R-22, R-46 |
| Read-back goes through the flash driver | Cannot see faults the driver hides | R-23 |
| Status freshness during a flash write | Nothing runs while the flash is being written | R-24, R-42 |
| This analysis has had no review | Needs a team workshop | R-18 |
| Wrong key passphrase or mismatched key cannot be detected on the device | Needs decrypting the key; the passphrase is checked, the match only when the key carries its public point | R-27 |
| RADIUS server certificate validity not enforced | No trusted time before the association | R-28 |
| Trust anchors are the issuers in the client chain | No server-CA characteristic; the owner decides (ENTERPRISE-WIFI.md section 9) | R-30 |
| The whole enterprise path is unverified, and its `esp-radio` configuration names are guesses | Never compiled or run | R-31, R-45 |
| The stated key requirement (hardware-resident, never leaves) is not met on the ESP32-C6 | No ECDSA peripheral, P-256-only ECC, RSA-only DS, and a radio driver that takes a buffer | R-32 |
| The key is in RAM while Wi-Fi runs | The radio driver needs it for every handshake | R-33 |
| The software PBES2 is new and unreviewed | Hand-written safe Rust checked against known answers only | R-37 |
| The slice time of the PBKDF2 is unmeasured | 64 iterations per slice is an estimate | R-38 |
| The hardware vault backend is unverified | Written from memory, never compiled or run | R-39 |
| Any code on the device can derive the KEK | No privilege separation, no caller check | R-40 |
| The key-store level is measured by a probe and rests on an unchecked eFuse state | Fails closed; verified by acceptance tests and `espefuse summary` | R-34, R-35, R-36, R-47 |
| SNTP is unauthenticated | An internal time source is the remedy | R-41 |
| A flash erase or write stops the CPU | Unmeasured; rare and attended | R-42 |
| RAM is not cleared by a reset | `panic = "abort"` runs no `Drop`; no boot-time scrub | R-43 |
| The TLS library does not check certificate dates | The wall-clock hook is not installed | R-44 |
| The dependency set is unresolved and C code sits under the TLS library | No network to resolve it; no lock file | R-46 |
| The HMAC peripheral is SHA-256 only | CNSA gap G12 | R-47 |

## 8. References

- Leveson and Thomas, *STPA Handbook*, MIT, 2018: <https://www.mit.stamp-institute.com/get_file.php?name=STPA_Handbook.pdf>
- MIT PSAS, handbooks and materials: <https://www.mit.stamp-institute.com/handbooks>, <https://psas.mit.edu/materials>
- Young and Leveson, *Systems thinking for safety and security* (STPA-Sec), ACSAC 2013: <https://dspace.mit.edu/entities/publication/c43a36bd-46c9-4a85-8ffb-35d8764b57a3>
- Thomas, *STPA step 4, a formal scenario approach*, MIT PSAS: <https://psas.mit.edu/uploads/2024-STPA-Scenarios-New-Approach.pdf>
- ESP32-C6 strapping pins (GPIO4, GPIO5, GPIO8, GPIO9, GPIO15) as listed by pin guides: <https://www.espboards.dev/blog/esp32-strapping-pins/>, <https://solderhub.com/articles/esp32-c6-pinout-guide>; boot mode selection by GPIO9: <https://docs.espressif.com/projects/esptool/en/latest/esp32c6/advanced-topics/boot-mode-selection.html>
