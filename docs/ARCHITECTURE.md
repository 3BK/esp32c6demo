# Architecture

Practice: ISO/IEC/IEEE 42010 style architecture description (stakeholders, views, decisions). The hazard-oriented
control structure of the same system is in [STPA-ANALYSIS.md](STPA-ANALYSIS.md#3-step-2---control-structure).

## Context

```mermaid
flowchart LR
    Client["BLE provisioning client<br/>(phone / laptop)"] -- "BLE, LE Secure Connections<br/>encrypted + authenticated, not bonded<br/>first use only" --> Dev
    subgraph Dev["ESP32-C6 firmware"]
        BLE["BLE adapter<br/>(esp32-nimble or raw NimBLE)"]
        PROF["GATT profile<br/>(rules, ATT errors)"]
        PROV["Provisioning<br/>(stage, commit, lock)"]
        GRD["Pairing guard"]
        NVS[("NVS<br/>app_cfg")]
        WIFI["Wi-Fi station<br/>WPA3 / WPA2 personal<br/>or enterprise (EAP-TLS)"]
        SNTP["SNTP"]
        HTTP["HTTPS client"]
        WRK["Worker task<br/>(tick every 2 s)"]
        HMI["HMI task<br/>(BOOT button, indicator)"]
        BLE --> PROF
        PROF --> PROV
        BLE --> GRD
        PROV --> NVS
        PROV --> WIFI
        WRK --> HTTP
        SNTP --> HTTP
        HMI -- "factory reset" --> NVS
    end
    WIFI -- "committed mode" --> AP["Access point"]
    AP -. "EAP-TLS (enterprise modes)" .-> RADIUS["RADIUS server"]
    HTTP -- "HTTPS, TLS 1.2/1.3<br/>cert validation" --> Collector["Telemetry collector<br/>(CNSA TLS policy)"]
    SNTP -- "NTP" --> NTP["Time source"]
    Dev -. "UART console<br/>(passkey, logs)" .-> Operator["Operator"]
```

## Provisioning lifecycle

```mermaid
stateDiagram-v2
    [*] --> Unprovisioned: boot, no commit marker
    [*] --> Locked: boot, marker and valid values
    [*] --> Faulted: boot, marker but invalid values
    Unprovisioned --> Unprovisioned: stage SSID / mode / credentials / URL (RAM only; chain and key in chunks)
    Unprovisioned --> Unprovisioned: connection starts or ends (staged values discarded)
    Unprovisioned --> Locked: commit (validate all, persist, read back, marker last)
    Unprovisioned --> Unprovisioned: commit fails (incomplete, invalid, flash error)
    Locked --> Locked: any write or commit is rejected
    Faulted --> Faulted: any write or commit is rejected
    Locked --> Unprovisioned: factory reset (BOOT held 10 s) + restart
    Faulted --> Unprovisioned: factory reset (BOOT held 10 s) + restart
```

Rules enforced by `Provisioning` (library crate, unit tested):
- Values are **staged in RAM** and are discarded whenever a BLE connection starts or ends; nothing is stored and
  nothing reaches Wi-Fi before the commit.
- `commit` validates the whole set, calls the persist function, and only then locks. The persist function writes the
  NVS keys with the marker `prov_done` last, **reads them back and compares**, and removes the marker on a mismatch.
- A reboot reads the marker back: provisioned devices stay locked. Reboot alone never unlocks.
- Only a physical factory reset erases the NVS partition and wipes the in-memory state.

## Code structure

| Layer | Files | Rule |
|-------|-------|------|
| Pure logic (library) | `src/lib.rs`, `config.rs`, `contract.rs`, `enterprise.rs`, `pem.rs`, `der.rs`, `gatt.rs`, `guard.rs`, `status.rs`, `telemetry.rs`, `reset.rs` | No ESP-IDF types, `#![forbid(unsafe_code)]`, no logging, fully unit tested on the host. |
| BLE adapters (binary) | `src/ble_common.rs`, `ble_wrapper.rs`, `ble_idf.rs` | Register `Characteristic::ALL`, forward every event to `BleContext`; no rules of their own. Exactly one adapter is compiled in. |
| Firmware wiring (binary) | `src/main.rs`, `firmware.rs`, `storage.rs`, `platform.rs` | Only compiled for `target_os = "espidf"`; call the library for every decision. `unsafe` only in `platform.rs` and `ble_idf.rs`, each block with a `SAFETY:` comment (CI checks). |
| Verification | `tests/` | Integration-style unit tests against the library's public API. |

### Enterprise credentials

`enterprise.rs` validates the identity, the certificate chain and the encrypted key; `pem.rs` and `der.rs` are the strict
PEM / base64 reader and a minimal DER reader it uses (no crypto or X.509 crate, so the lock file is unchanged). `config.rs` holds
`EnterpriseCredentials` inside `DeviceConfig` and the staging rules: the chain and key are uploaded as appended chunks, an
empty write clears, nothing is judged until the commit, and a Wi-Fi passphrase and enterprise material may not be staged
together. `platform.rs` hands the credentials to the supplicant (`esp_eap_client_*`, unsafe, with `SAFETY:` comments) and
`firmware::start_wifi` chooses the authentication method. Details, limits and the unverified parts:
[ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md).

### The BLE layer

`gatt.rs` holds the characteristic list, the access rules (only `status` is readable; everything else is write-only),
the link-security check and the mapping from every rejection to an ATT error code. `ble_common.rs` turns radio events
into calls on it (`BleContext::write`, `connected`, `disconnected`). The adapters are thin, so replacing the BLE
library means replacing one file. Details, evidence and the cut-over procedure: [BLE-LAYER.md](BLE-LAYER.md).

## Platform

| Layer | Component |
|-------|-----------|
| Hardware | ESP32-C6-DevKitC-1-N8 (RISC-V `riscv32imac`, 8 MB flash, Wi-Fi 6, BLE 5) |
| RTOS and SDK | ESP-IDF v6.0.3: FreeRTOS, lwIP, Mbed TLS 4, NimBLE and the Wi-Fi stack as bundled in that release |
| Rust bindings | `esp-idf-sys` 0.38.1, `esp-idf-hal` 0.47.0, `esp-idf-svc` 0.53.0, `embedded-svc` 0.29.0, `esp32-nimble` 0.13.0 |
| Language | Rust 1.100.1 (stable), edition 2024; `std` built from source for the target |

Rust `std::thread` threads are FreeRTOS tasks, and the NimBLE host runs in its own FreeRTOS task. Versions and the
reasons behind them: [BUILD-AND-TEST.md](BUILD-AND-TEST.md#version-baseline-checked-2026-12-11).

## Runtime behaviour

```mermaid
sequenceDiagram
    participant C as BLE client
    participant D as Device
    participant N as NVS
    participant S as Collector
    D->>D: boot, load NVS (marker decides the state)
    D->>D: passkey -> UART console
    C->>D: connect, pair (passkey)
    C->>D: write SSID / passphrase / mode / URL (staged, RAM only)
    D-->>C: status unprovisioned:ready
    C->>D: write "commit"
    D->>D: validate all fields together
    D->>N: persist (marker last), read back, compare
    D->>D: lock, stop advertising, end the connection
    loop every 500 ms
        D->>D: advertising decision, status, Wi-Fi stop if wiped
    end
    loop every 5 s
        D->>D: start Wi-Fi once, reconnect with back-off
        alt connected, time synced
            D->>S: POST {"device","tick"} over HTTPS
            S-->>D: 2xx
        end
    end
    Note over D: HMI task, every 100 ms: BOOT held 10 s -> erase NVS, wipe RAM, wait for release, restart
```

### Concurrency

- **Main task** (stack 8 KiB via `CONFIG_ESP_MAIN_TASK_STACK_SIZE`): advertising decision, status publication and
  wipe handling every 500 ms; Wi-Fi supervision and telemetry every 5 s.
- **HMI task** (`hmi`, 4 KiB stack): every 100 ms reads the BOOT button, runs the hold timer, drives the indicator
  and executes the factory reset. It does not wait for the main loop, which can be blocked by a Wi-Fi connect or a
  10 s POST timeout.
- **Worker thread** (`freertos_worker`, 8 KiB stack): increments a tick every 2 s and sends it over a bounded queue
  (depth 8, drops when full).
- **NimBLE host task**: runs the radio callbacks, which take the shared `Mutex<Provisioning>`, stage or commit, and
  return. The commit callback performs the NVS write before it answers the client. The factory reset takes the same
  lock. A poisoned mutex is recovered rather than panicking.

### Failure handling

| Condition | Behaviour |
|-----------|-----------|
| Invalid, oversized or late BLE write | ATT write rejected with a code that says why, state unchanged, one warning logged (no value). |
| Write on a weak link | Rejected with ATT 5 or 15 before anything else is looked at. |
| Repeated failed pairing | Advertising stops for a doubling lock-out; the passkey is rotated. |
| Commit with a missing or inconsistent field | Rejected; staged values kept; client corrects and commits again. |
| NVS write fails or the read-back differs | Commit rejected (ATT 142), marker removed, device stays unprovisioned, client may retry. |
| Marker present but stored values invalid | Status `fault`; no writes; factory reset required. |
| Wi-Fi start failure | Logged once; retried each service cycle. |
| Wi-Fi connection failure | Exponential back-off 5 s to 5 min; status stays `connecting:<ssid>`. |
| Telemetry failure or non-2xx | Warning logged; next tick is tried on the next cycle. |
| Factory reset: erase fails | Logged; nothing is changed; the button must be held again. |
| Panic or watchdog | Print and reboot (`CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT`). |

## Design decisions

| Decision | Reason |
|----------|--------|
| Stage in RAM, then one atomic commit that locks | The values arrive in separate BLE writes; a lock-on-first-write would make a typo permanent, and persisting each write would allow a half-configured device. |
| Staged values die with the connection | A commit must act only on what the committing client wrote (STPA UCA-2.7). |
| Lock is a persisted marker, not a RAM flag | A reboot must not reopen provisioning. |
| Read back before locking | A flash write that reports success is not proof (STPA LS-5). |
| Physical factory reset (10 s BOOT hold while running), sampled by its own task | "Changes require a reset" needs an action only someone at the device can take, and it must work when the main loop is busy (STPA LS-3). |
| Reset takes the commit lock and wipes RAM | No race between the two, and no old credentials in use after a reset (STPA LS-4). |
| No bonding, no persisted BLE keys | Nothing may outlive the passkey. |
| Pairing lock-out in the application | Bounds passkey guessing without relying on stack behaviour that was not verified (STPA LS-1). |
| One BLE connection at a time | Staging and commit cannot interleave between two clients. |
| BLE rules in a tested profile, adapters thin | The BLE library can be replaced without re-deriving the rules (STPA UCA-5.5). |
| WPA3 by default, WPA2 only by explicit choice, threshold = the chosen mode | Prevents silent downgrade; keeps compatibility possible. Neither is CNSA; see CNSA-ALIGNMENT. |
| Enterprise credentials follow the same stage, commit, lock lifecycle | No new way to change a deployed device; one set of rules to review (STPA UCA-2.1). |
| `wpa3-enterprise` is the 192-bit mode | P-384 credentials and the CNSA direction; the one CNSA-aligned Wi-Fi mode (gap G1). |
| Chain and key uploaded as appended chunks, validated as a whole at the commit | An attribute holds at most 512 bytes; a partial upload cannot be judged. |
| Own minimal DER reader, no X.509 crate | No new dependency; bounded, panic-free parsing of untrusted input; tested with real OpenSSL output. |
| Blobs read into heap buffers | The commit runs on the 6 KiB NimBLE host stack. |
| The key's passphrase and its match to the certificate are checked off-device | The device never decrypts the key; `scripts/check_enterprise_credentials.py` does (R27). |
| BLE advertising only while unprovisioned and not locked out; configuration characteristics write-only | Smallest possible exposure window and no read-back of the target or credentials. |
| Wi-Fi driver not given the NVS partition | Avoids a second plaintext copy of the passphrase written by the driver (the effect on RF calibration storage was not verified). |
| GPIO through the ESP-IDF C API, indicator on GPIO10 | `PinDriver::input` differs between `esp-idf-hal` releases; GPIO4 is listed as a strapping pin. |
| No build-time Wi-Fi credentials | Credentials in a firmware image end up in CI artifacts and release downloads. |
| HTTPS-only by default, `insecure-lab` feature for the lab | Makes the safe path the default and the unsafe path an explicit, visible build choice. |
| SNTP before TLS | Certificate validity cannot be enforced without a clock. |
| `ldproxy` linker, firmware-only `build-std` aliases (`cargo fw`) | Standard esp-rs linker setup; keeps the unstable Cargo feature out of host tests, clippy and rustfmt. |
| Stable Rust with `RUSTC_BOOTSTRAP=1` for the firmware build step | The target is Tier 3, so `std` is built from source. The exception is scoped to one step and recorded in `BUILD-INFO.txt`; a pinned nightly is the documented fallback. |
| ESP-IDF v6.0.3 with newlib, not 6.1.1 or picolibc | The locked `esp-idf-sys` 0.38 documents compatibility with ESP-IDF 6.0; 6.1 support arrives with the 0.39 line, which `esp32-nimble` 0.13 cannot use yet. |

## Interfaces

BLE: [`contracts/ble-provisioning-contract.json`](../contracts/ble-provisioning-contract.json).
Telemetry and collector TLS policy: [`contracts/http-telemetry-contract.json`](../contracts/http-telemetry-contract.json).
NVS namespace `app_cfg`, keys `wifi_ssid`, `wifi_pass`, `wifi_mode`, `telem_url`, `prov_done`, and for the enterprise modes
`wifi_ident`, `ent_chain`, `ent_key`, `ent_kpass` (plaintext unless flash/NVS encryption is enabled; a personal
configuration has no enterprise keys and the reverse).
