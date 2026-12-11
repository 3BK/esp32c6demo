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
| Who | One analyst (the assistant that wrote the package), working from the source, the contracts and the documents of this repository. |
| Reviewed by | Nobody yet. STPA is meant to be done by a team of security, operations and domain people; this is a **first iteration for that team to correct**. |
| Verified on hardware | No. Every statement about device behaviour is either read from the code or marked as unverified. Mitigations are verified by host unit tests where they are pure logic and by hardware acceptance tests (HAT) otherwise. |
| Scope | The firmware (BLE provisioning, Wi-Fi, telemetry, local reset button and indicator), its stored data, and the pipeline that builds it. The access point, the collector, the time source, phones and BLE client apps, and any equipment the device might later be attached to are **environment**. |
| Output | Losses, hazards, constraints, a control structure, 56 unsafe control actions (UCAs), 15 loss scenarios and the changes that 0.5.0 and 0.6.0 made because of them (0.6.0: enterprise Wi-Fi). |
| Re-run when | a controller or control action is added or changed (a new BLE characteristic, a new button function, OTA updates), the BLE layer is replaced, the device is attached to anything that moves or switches something, or an incident or near miss occurs. |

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
| H-4 | Secrets leave the provisioning channel (logs, BLE reads, flash, artifacts) | L-1 |
| H-5 | The device cannot start, be commissioned, run its main function or be recovered | L-3 |
| H-6 | The device is reset, or left open for provisioning, by an unauthorised party or by accident | L-2, L-3 |
| H-7 | The device runs firmware that is unverified, tampered with, built from an unreviewed source, or built with insecure options | L-5, L-1 |
| H-8 | Telemetry is accepted as genuine although it was sent over an unprotected channel or with a wrong clock | L-4 |
| H-9 | The operator holds a wrong belief about the device state (open or locked, connected or not, secure or not) and acts on it | L-2, L-3 |

### System-level constraints

| ID | Constraint | Hazards |
|----|-----------|---------|
| SC-1 | The device must accept configuration only from a party that has authenticated over an encrypted link, and must limit repeated attempts to authenticate. | H-1 |
| SC-2 | After commissioning, the configuration must not change except by a physical action at the device that also destroys the old configuration. | H-2, H-6 |
| SC-3 | The device must join only the committed network at no less than the committed security level, and report only to the committed endpoint, over a validated TLS session with a trustworthy clock. | H-3, H-8 |
| SC-4 | Secrets must exist only where they are needed: never readable over BLE, never logged, never compiled into an image, scrubbed when no longer needed. | H-4 |
| SC-5 | No input from outside may stop the device from starting or running, and the device must stay recoverable by a person at the device. | H-5 |
| SC-6 | Resetting and provisioning must require deliberate acts that an unauthorised party cannot perform remotely and that accident or timing cannot trigger. | H-6 |
| SC-7 | Only reviewed, reproducible, labelled builds without lab options may be flashed, and every change to a security-relevant component must be re-verified. | H-7 |
| SC-8 | Telemetry must not be sent before the clock is synchronised, and only 2xx responses count as delivery. | H-8 |
| SC-9 | The device must show the operator its real state, and the operator must be able to tell why an action was refused. | H-9 |

## 3. Step 2 - control structure

```mermaid
flowchart TB
    OWN["Owner / security governance<br/>(procedures, release decisions)"]
    OP["Operator at the device"]
    CI["C5 Build and release<br/>(GitHub Actions)"]
    CLI["C1 Provisioning client<br/>(phone or laptop, BLE central)"]
    subgraph FW["Firmware on the ESP32-C6"]
        GATT["C2 Provisioning controller<br/>(GATT profile + state machine)"]
        MAIN["C3 Connectivity controller<br/>(main loop: advertising, Wi-Fi, telemetry, status)"]
        HMI["C4 Local HMI controller<br/>(button, indicator)"]
    end
    NVS[("Stored configuration<br/>NVS")]
    LINK["BLE link"]
    WIFI["Wi-Fi association"]
    TLS["TLS session to collector"]
    IMG["Firmware image on flash"]
    LED["Indicator output"]
    BTN["BOOT button"]

    OWN --> OP
    OWN --> CI
    OP --> CLI
    OP -- "press BOOT 10 s" --> BTN
    OP -- "flash image" --> IMG
    CI -- "publish artifact (CA-15)" --> IMG
    CLI -- "pair, stage, commit (CA-1..3)" --> LINK
    LINK --> GATT
    GATT -- "persist, lock (CA-5)" --> NVS
    GATT -- "ATT result (CA-6)" --> LINK
    NVS --> MAIN
    MAIN -- "advertise / stop (CA-7, CA-8)" --> LINK
    MAIN -- "start, reconnect (CA-9, CA-10)" --> WIFI
    MAIN -- "POST (CA-11)" --> TLS
    MAIN -- "status (CA-12)" --> LINK
    BTN --> HMI
    HMI -- "erase + restart (CA-13)" --> NVS
    HMI -- "blink pattern (CA-14)" --> LED
    LED -. feedback .-> OP
    LINK -. "status, ATT errors" .-> CLI
    GATT -. "lock state" .-> MAIN
```

### Control actions, feedback and process models

| Controller | Control actions | Feedback it has | Process model it needs |
|------------|-----------------|-----------------|------------------------|
| C1 Provisioning client (operator) | CA-1 pair with passkey; CA-2 stage a value; CA-3 commit | status characteristic; ATT error code of each write; the serial console | whether it is talking to the right device; what has been staged; whether the device is still open |
| C2 Provisioning controller | CA-4 stage a write; CA-5 persist and lock; CA-6 refuse a write | link security of the connection; result of the NVS write and read-back | state (unprovisioned, locked, faulted); what is staged; whether the link is secure |
| C3 Connectivity controller | CA-7 start advertising; CA-8 stop advertising and disconnect; CA-9 start Wi-Fi; CA-10 reconnect; CA-11 POST telemetry; CA-12 publish status | pairing-guard state; Wi-Fi events; SNTP status; HTTP status | whether provisioning is still open; whether pairing is under attack; whether time is valid |
| C4 Local HMI controller | CA-13 factory reset; CA-14 drive the indicator | button level; provisioning state | how long the button has really been held; what state to show |
| C5 Build and release | CA-15 publish an artifact | test, audit and `sdkconfig` check results | which source and options the build used |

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
| UCA-1.8 | CA-3 | P | The client commits a wrong key passphrase, or a key that does not belong to the leaf certificate, which the device cannot detect | H-5 | **Accepted**: REQ-ENT-002 (checked off-device by `scripts/check_enterprise_credentials.py`); only a factory reset recovers (R-27); HAT-22 |
| UCA-1.9 | CA-2 | P | The client sends the private key and its passphrase over a BLE link whose cryptography (P-256, AES-128) is weaker than the credentials | H-4 | **Accepted**: REQ-ENT-003 and R-16 (CNSA gap G2); provision in a controlled place; R-29 |
| UCA-1.10 | CA-2 | P | The client stages a Wi-Fi passphrase together with an enterprise mode, or enterprise material with a personal mode (the mode write was forgotten) | H-3, H-9 | REQ-PROV-013 (`credential-mix` in the status and at the commit); HAT-23 |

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
| UCA-2.12 | CA-5 | P | Persists the key and its passphrase in plaintext NVS | H-4 | **Accepted**: REQ-ENT-003 and R-29 (flash and NVS encryption before field use) |
| UCA-2.13 | CA-5 | P | A key left over from an interrupted earlier commit makes the read-back, or the next boot, see a mixed configuration | H-5 | REQ-PROV-012 (keys that do not belong to the mode are removed before the marker is written); REQ-PROV-006 (mixed stored values are faulted); HAT-4 |
| UCA-2.14 | CA-4 | P | The commit callback overflows the 6 KiB NimBLE host stack while reading the stored chain and key back | H-5 | REQ-ENT-003 (blobs are read into heap buffers, never into stack arrays); HAT-20 |

### C3 Connectivity controller (main loop)

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-3.1 | CA-7 | P | Advertises, or leaves a BLE connection open, while the device is locked | H-1, H-2 | REQ-SEC-009 (advertising only while unprovisioned; connections terminated); HAT-11 |
| UCA-3.2 | CA-8 | TW | Stops advertising too late after a commit (up to 5 s in 0.4.0) | H-1 | REQ-SEC-009 (decision every 500 ms); HAT-11 |
| UCA-3.3 | CA-7 | P | Keeps advertising during repeated failed pairing attempts | H-1 | REQ-SEC-010; HAT-13 |
| UCA-3.4 | CA-7 | NP | Does not advertise, or advertises without name or service UUID, so the device cannot be commissioned | H-5 | REQ-BLD-005 (split payload in the raw adapter); HAT-18; R-21 |
| UCA-3.5 | CA-9 | P | Starts Wi-Fi at a weaker security level than committed | H-3 | REQ-SEC-002, REQ-PROV-007; HAT-10 |
| UCA-3.6 | CA-10 | P | Retries the Wi-Fi connection at full speed for ever (wrong passphrase, absent access point) | H-5 | REQ-REL-001 (exponential back-off); HAT-16 |
| UCA-3.7 | CA-9 | ST | Keeps Wi-Fi running with the old credentials after a factory reset wiped them | H-6 | REQ-SEC-013 (main loop stops Wi-Fi when the configuration is gone); HAT-12 |
| UCA-3.8 | CA-11 | TW | Posts telemetry over HTTPS before the clock is synchronised | H-8 | REQ-SEC-003; HAT-6 |
| UCA-3.9 | CA-11 | P | Posts telemetry in clear text or to another host because the HTTP client followed a redirect | H-3, H-8 | REQ-SEC-005, REQ-CRY-001; HAT-5 (case e). Whether the client follows redirects is **unverified**: **Accepted** until HAT-5 (R-20) |
| UCA-3.10 | CA-11 | P | Counts any HTTP status as delivered | H-8 | REQ-TEL-002 |
| UCA-3.11 | CA-12 | P | Publishes a status that does not match the real state | H-9 | REQ-STA-001, REQ-PROV-011 |
| UCA-3.12 | CA-12 | P | Writes secrets (passphrase, URL tokens, passkey) to the log | H-4 | REQ-SEC-001 (redaction; passkey on the console only) |
| UCA-3.13 | CA-11 | ST | A blocked Wi-Fi connect or POST keeps the loop from doing anything else for many seconds | H-5, H-9 | Bounded timeouts; reset and indicator moved to their own task (REQ-SEC-014); **Accepted** for status freshness (R-24) |
| UCA-3.14 | CA-9 | P | Starts enterprise Wi-Fi without validating the RADIUS server because no CA was installed | H-3 | REQ-ENT-001 (at least two certificates), REQ-ENT-004 (every certificate after the leaf is a trust anchor); HAT-21 |
| UCA-3.15 | CA-9 | P | In `wpa3-enterprise` mode accepts a WPA2-Enterprise access point | H-3 | REQ-ENT-004, REQ-SEC-002; HAT-21 (unverified, R-31) |
| UCA-3.16 | CA-9 | P | Accepts an expired or not-yet-valid RADIUS server certificate because there is no trusted time before the association | H-3 | **Accepted**: R-28; HAT-24 |
| UCA-3.17 | CA-9 | ST | The software P-384 handshake starves the idle task and the task watchdog reboots the device in a loop | H-5 | REQ-ENT-004 (watchdog timeout raised to 20 s); R-31; HAT-24 |
| UCA-3.18 | CA-9 | P | Hands the credentials to the supplicant again on every start retry and leaks a copy each time until the heap is exhausted | H-5 | REQ-ENT-004 (configured and enabled once per boot); HAT-24 |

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

### C5 Build and release

| ID | CA | Type | Unsafe control action | H | Resolution |
|----|----|------|-----------------------|---|------------|
| UCA-5.1 | CA-15 | P | Publishes an artifact from an unreviewed pull request that looks like a release | H-7 | REQ-BLD-006 (artifact named with the commit, build record says the event); HAT-8; R-26 |
| UCA-5.2 | CA-15 | P | Publishes a build with `insecure-lab` or the experimental BLE adapter | H-7 | REQ-BLD-002, REQ-BLD-005 (experimental build is never uploaded) |
| UCA-5.3 | CA-15 | NP | Does not notice that a security setting never reached the generated `sdkconfig` | H-1, H-4 | REQ-BLD-004 (required, forbidden and advisory tiers) |
| UCA-5.4 | CA-15 | P | Ships a dependency with a known vulnerability | H-7 | REQ-BLD-001 (`cargo-audit`, locked versions) |
| UCA-5.5 | CA-15 | TW | Replaces the BLE layer or another security-relevant component without re-verifying it | H-1, H-5 | REQ-BLD-005 (replaceable adapter, cut-over gates), HAT-9, HAT-19; R-22 |
| UCA-5.6 | CA-15 | NP | Does not notice that the host build is broken because the build script needs a feature that only the ESP target switches on | H-7 | REQ-BLD-007 (the validator checks the `espidf` feature; the host-tests job builds it) |
| UCA-5.7 | CA-15 | P | Ships stale files or secrets: copies of old tests at the repository root, a private key in a source file | H-7, H-4 | REQ-BLD-008 (validator hygiene checks) |

## 5. Step 4 - loss scenarios

Each scenario names the UCA, the causal factors found by walking the control loop (controller, process model,
algorithm, feedback, actuator, communication), and what stops it.

| ID | UCA | Scenario and causal factors | What stops it |
|----|-----|-----------------------------|---------------|
| LS-1 | UCA-1.2, UCA-3.3 | A party in radio range pairs repeatedly. *Process model:* the device does not know it is being attacked. *Algorithm:* 0.4.0 used one passkey for the whole boot and imposed no limit. *Feedback:* nothing counts failed attempts. Whether NimBLE enforces the Security Manager's repeated-attempts delay was **not verified**. | `PairingGuard`: 5 consecutive failed sessions stop advertising for 60 s, doubling to 15 min; the passkey is rotated; a reboot clears the counters (REQ-SEC-010). |
| LS-2 | UCA-1.1, UCA-2.7 | One person stages the SSID and URL and walks away; later another connection commits. *Process model:* the commit assumes that what is staged was entered by the person now committing. *Algorithm:* staged values lived in RAM until reboot. | Staged values are discarded when a connection starts and when it ends (REQ-PROV-010); the status shows what is missing (REQ-PROV-011). |
| LS-3 | UCA-4.1, UCA-3.13 | The collector hangs. Each POST blocks the main loop for its 10 s timeout. 0.4.0 read the button once per loop iteration and credited at most 1 s per sample, so a real 10 s hold needed about 100 s. *Feedback:* the owner concludes the reset is broken. | A separate task samples the button every 100 ms (REQ-SEC-014); the unit test shows 100 samples reach the threshold. |
| LS-4 | UCA-2.5, UCA-4.4 | The button is held while a commit is being written. *Communication:* the two actions do not coordinate; 0.4.0's reset did not take the commit lock and left the old configuration in RAM for up to 30 s. | Reset takes the same lock, erases storage first, then wipes RAM; the main loop stops Wi-Fi when the configuration is gone (REQ-SEC-013). |
| LS-5 | UCA-2.3 | A flash write reports success but stores a short or wrong value. *Feedback:* nothing reads the data back, so the device locks onto a configuration that will not load. | Read-back and comparison before the lock; the commit marker is removed if they differ (REQ-PROV-012). A fault that the NVS API itself hides is not detectable (R-23). |
| LS-6 | UCA-3.6 | A wrong passphrase is committed. *Algorithm:* reconnect every 5 s for ever, which an access point may treat as an attack and which keeps the radio busy. | Exponential back-off 5 s to 5 min (REQ-REL-001). The operator still has to reset to correct the passphrase (by design). |
| LS-7 | UCA-3.9 | A collector or an on-path party answers the POST with a redirect to an `http://` URL. *Process model:* the device believes the destination is the committed one. *Algorithm:* the HTTP client's redirect behaviour is not known. | Contract: the collector must not redirect; HAT-5 case (e) observes whether a cleartext request ever leaves the device. **Unverified**, therefore listed as R-20. |
| LS-8 | UCA-5.1 | A pull-request build produces an artifact named like a release; someone flashes it. *Process model:* the artifact does not say where it came from. | The artifact is named with the commit, the build record states the triggering event, and the documentation says to flash only artifacts of a push to the protected `main` branch (REQ-BLD-006). |
| LS-9 | UCA-3.4 | The advertisement carries a 12-character name and a 128-bit UUID, which together need 32 of the 31 bytes a legacy payload has. *Algorithm:* the `esp32-nimble` adapter keeps the original combined payload. | The raw adapter splits them (UUID in the advertisement, name in the scan response); HAT-18 shows what a scanner sees for each adapter. **Unverified for the default adapter** (R-21). |
| LS-10 | UCA-4.6 | 0.4.0 drove GPIO4, which pin guides list as a strapping pin (and a JTAG pin). A load or probe on it can change the boot configuration. | The indicator moved to GPIO10, and a unit test keeps it out of the strapping, JTAG, USB and flash pin sets (REQ-HMI-002). The pin lists come from third-party guides and should be checked against the ESP32-C6 datasheet. |
| LS-11 | UCA-3.1, UCA-3.2 | A client is connected when the commit locks the device. *Algorithm:* 0.4.0 stopped advertising at the next 5 s cycle and left the connection alone. | Decision every 500 ms; the raw adapter terminates the connection, and every later write is refused anyway (REQ-SEC-009, REQ-PROV-009). The `esp32-nimble` adapter cannot terminate it (R-21). |
| LS-12 | UCA-1.7 | A BLE client times out on a write of the chain and repeats it; the first write had arrived, so the chunk is appended twice. *Process model:* the client treats a write as idempotent. *Algorithm:* chunks are appended. *Feedback:* nothing says the chain is corrupt until it is complete. | The status shows `unprovisioned:invalid:pem-format` once the data is complete, an empty write clears the value, and the corrected upload reaches `ready`; the commit refuses a corrupt chain and stores nothing (REQ-PROV-014, REQ-ENT-001). |
| LS-13 | UCA-1.8 | The operator enters the passphrase of an older key. The device cannot decrypt, so it stores the values and locks; the association never succeeds and the status stays `connecting`. *Feedback:* nothing on the device distinguishes this from an unreachable access point. | `scripts/check_enterprise_credentials.py` decrypts the key and compares it with the leaf certificate before the upload (REQ-ENT-002); otherwise only a factory reset recovers (accepted, R-27; HAT-22 records what the log shows). |
| LS-14 | UCA-3.14, UCA-3.15 | An attacker runs an access point and a RADIUS server for the same SSID. If the device did not validate the server certificate, or accepted a WPA2-Enterprise access point in `wpa3-enterprise` mode, it would present its client certificate to the attacker. | The chain must contain an issuing CA, which is always installed as trust anchor; WPA3-Enterprise 192-bit requires protected management frames and Suite-B ciphers (REQ-ENT-001, REQ-ENT-004). Unverified until HAT-21 (R-31); the expiry of the server certificate is not checked (R-28). |
| LS-15 | UCA-3.17, UCA-3.18, UCA-2.14 | The EAP-TLS handshake runs P-384 in software next to the BLE stack: the idle task is starved (default watchdog 5 s), the start is retried every cycle and leaks a copy of the credentials, and the commit callback reads a 6 KB chain back into a stack array of a 6 KiB task. | Watchdog raised to 20 s, supplicant set-up once per boot, heap buffers for the blobs (REQ-ENT-003, REQ-ENT-004); the real timing and heap are measured by HAT-20 and HAT-24 (R-31). |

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
| 18 | UCA-5.6, UCA-5.7 | `embuild` `espidf` feature check, stray root files, private-key armour | REQ-BLD-007, REQ-BLD-008 | `validate_contracts.py` |

### The BLE-layer decision seen as a control problem

Replacing the BLE library changes a controller on the attacker-reachable side of the system, and it cannot be
verified in the environment that produced this package. UCA-5.5 (a security-relevant component changed without
re-verification) is therefore the relevant hazard, and STPA's answer is to change one controller at a time, behind
constraints that do not move. Hence: the rules every adapter must follow were extracted into a tested profile
(`gatt.rs`), a second adapter on ESP-IDF's own NimBLE host was written, but the **default stays on the adapter
that follows the original, community-used API** until the second one has compiled and passed HAT-19. The decision,
its evidence and the cut-over gates are in [BLE-LAYER.md](BLE-LAYER.md).

## 7. Not resolved (accepted or open)

| Item | Why it remains | Where tracked |
|------|----------------|---------------|
| Typos committed by the operator | Recoverable by a physical reset; a confirmation protocol would need a client-side hash that this package cannot test | R-25 |
| Physical access wipes the device | By design; the lock is a *remote* control | R-14 |
| Brute-force lock-out can be used to deny commissioning for a while | Needs radio proximity; a reboot clears it | R-19 |
| Redirect behaviour of the HTTP client | Unverified | R-20 |
| Advertisement payload of the default adapter; no connection termination there | Unverified; the raw adapter fixes both | R-21 |
| Raw adapter unverified | Never compiled or run | R-22 |
| Read-back goes through the NVS API | Cannot see faults the API hides | R-23 |
| Status freshness during a blocking call | Bounded by the 10 s timeout | R-24 |
| This analysis has had no review | Needs a team workshop | R-18 |
| Wrong key passphrase or mismatched key cannot be detected on the device | Needs decrypting the key; checked off-device instead | R-27 |
| RADIUS server certificate validity not enforced | No trusted time before the association | R-28 |
| Key and passphrase stored together in plaintext NVS | Needed for every reconnect; flash and NVS encryption closes it | R-29 |
| Trust anchors are the issuers in the client chain | No server-CA characteristic; the owner decides (ENTERPRISE-WIFI.md section 9) | R-30 |
| The whole enterprise path is unverified | Never compiled or run | R-31 |

## 8. References

- Leveson and Thomas, *STPA Handbook*, MIT, 2018: <https://www.mit.stamp-institute.com/get_file.php?name=STPA_Handbook.pdf>
- MIT PSAS, handbooks and materials: <https://www.mit.stamp-institute.com/handbooks>, <https://psas.mit.edu/materials>
- Young and Leveson, *Systems thinking for safety and security* (STPA-Sec), ACSAC 2013: <https://dspace.mit.edu/entities/publication/c43a36bd-46c9-4a85-8ffb-35d8764b57a3>
- Thomas, *STPA step 4, a formal scenario approach*, MIT PSAS: <https://psas.mit.edu/uploads/2024-STPA-Scenarios-New-Approach.pdf>
- ESP32-C6 strapping pins (GPIO4, GPIO5, GPIO8, GPIO9, GPIO15) as listed by pin guides: <https://www.espboards.dev/blog/esp32-strapping-pins/>, <https://solderhub.com/articles/esp32-c6-pinout-guide>; boot mode selection by GPIO9: <https://docs.espressif.com/projects/esptool/en/latest/esp32c6/advanced-topics/boot-mode-selection.html>
