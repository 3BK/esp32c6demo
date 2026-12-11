# Architecture

Practice: ISO/IEC/IEEE 42010 style architecture description (stakeholders, views, decisions).

## Context

```mermaid
flowchart LR
    Client["BLE provisioning client<br/>(phone / laptop)"] -- "BLE, LE Secure Connections<br/>encrypted + authenticated<br/>first use only" --> Dev
    subgraph Dev["ESP32-C6 firmware"]
        BLE["NimBLE GATT server"]
        PROV["Provisioning<br/>(stage, commit, lock)"]
        NVS[("NVS<br/>app_cfg")]
        WIFI["Wi-Fi station<br/>WPA3 or WPA2"]
        SNTP["SNTP"]
        HTTP["HTTPS client"]
        WRK["Worker task<br/>(tick every 2 s)"]
        BTN["BOOT button<br/>(GPIO9, 10 s hold)"]
        BLE --> PROV
        PROV --> NVS
        PROV --> WIFI
        WRK --> HTTP
        SNTP --> HTTP
        BTN -- "factory reset" --> NVS
    end
    WIFI -- "WPA3 or WPA2 (committed)" --> AP["Access point"]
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
    Unprovisioned --> Unprovisioned: stage SSID / passphrase / mode / URL (RAM only)
    Unprovisioned --> Locked: commit (validate all, persist, marker last)
    Unprovisioned --> Unprovisioned: commit fails (incomplete, invalid, flash error)
    Locked --> Locked: any write or commit is rejected
    Faulted --> Faulted: any write or commit is rejected
    Locked --> Unprovisioned: factory reset (BOOT held 10 s) + restart
    Faulted --> Unprovisioned: factory reset (BOOT held 10 s) + restart
```

Rules enforced by `Provisioning` (library crate, unit tested):
- Values are **staged in RAM**; nothing is stored and nothing reaches Wi-Fi before the commit.
- `commit` validates the whole set, calls the persist function, and only then locks (a flash failure leaves the
  device unprovisioned and retryable).
- NVS keys are written in a fixed order with the marker `prov_done` last, so a power loss mid-commit leaves the
  device unprovisioned instead of half configured.
- A reboot reads the marker back: provisioned devices stay locked. Reboot alone never unlocks.
- Only a physical factory reset (long BOOT hold) erases the NVS partition (configuration and BLE bonds).

## Code structure

| Layer | Files | Rule |
|-------|-------|------|
| Pure logic (library) | `src/lib.rs`, `config.rs`, `contract.rs`, `status.rs`, `telemetry.rs`, `reset.rs` | No ESP-IDF types, `#![forbid(unsafe_code)]`, no logging, fully unit tested on the host. |
| Firmware wiring (binary) | `src/main.rs`, `src/firmware.rs` | Only compiled for `target_os = "espidf"`; calls the library for every decision; `unsafe` only for `esp_random` and the NVS erase, each with a `SAFETY:` comment (CI checks). |
| Verification | `tests/` | Integration-style unit tests against the library's public API. |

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
    D->>D: random passkey -> UART console
    C->>D: pair (passkey)
    C->>D: write SSID / passphrase / mode / URL (staged, RAM only)
    C->>D: write "commit"
    D->>D: validate all fields together
    D->>N: persist (marker last)
    D->>D: lock, stop BLE advertising
    loop every 5 s (10 x 500 ms)
        D->>D: start Wi-Fi once (WPA3 or WPA2 threshold), supervise, publish status
        alt connected, time synced
            D->>S: POST {"device","tick"} over HTTPS
            S-->>D: 2xx
        end
    end
    Note over D: BOOT held 10 s: erase NVS, wait for release, restart as unprovisioned
```

### Concurrency

- **Main task** (stack 8 KiB via `CONFIG_ESP_MAIN_TASK_STACK_SIZE`): GPIO4 toggle and button sampling every 500 ms;
  service cycle every 5 s.
- **Worker thread** (`freertos_worker`, 8 KiB stack): increments a tick every 2 s and sends it over a bounded queue
  (depth 8, drops when full).
- **NimBLE host task**: runs the write callbacks, which take the shared `Mutex<Provisioning>`, stage or commit, and
  return. The commit callback performs the NVS write before it answers the client. A poisoned mutex is recovered
  rather than panicking.

### Failure handling

| Condition | Behaviour |
|-----------|-----------|
| Invalid, oversized or late BLE write | ATT write rejected, state unchanged, one warning logged (no value). |
| Commit with a missing or inconsistent field | Rejected; staged values kept; client corrects and commits again. |
| NVS write fails during commit | Commit rejected, device stays unprovisioned, client may retry. |
| Marker present but stored values invalid | Status `fault`; no writes; factory reset required. |
| Wi-Fi start or connection failure | Logged (start failure once); status `disconnected`; retry on the next cycle. |
| Telemetry failure or non-2xx | Warning logged; next tick is tried on the next cycle. |
| Factory reset: erase fails | Logged; the device keeps running and the button must be held again. |
| Panic or watchdog | Print and reboot (`CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT`). |

## Design decisions

| Decision | Reason |
|----------|--------|
| Stage in RAM, then one atomic commit that locks | The three values arrive in separate BLE writes; a lock-on-first-write would make a typo permanent, and persisting each write would allow a half-configured device. |
| Lock is a persisted marker, not a RAM flag | A reboot must not reopen provisioning. |
| Physical factory reset (10 s BOOT hold while running) | "Changes require a reset" needs an action only someone at the device can take. Holding BOOT *during* reset selects the ROM download mode instead, so the gesture is while running and the firmware waits for release before restarting. |
| WPA3 by default, WPA2 only by explicit choice, threshold = the chosen mode | Prevents silent downgrade; keeps compatibility possible. Neither is CNSA; see CNSA-ALIGNMENT. |
| BLE advertising only while unprovisioned; configuration characteristics write-only | Smallest possible exposure window and no read-back of the target or credentials. |
| Wi-Fi driver not given the NVS partition | Avoids a second plaintext copy of the passphrase written by the driver (the effect on RF calibration storage was not verified). |
| No build-time Wi-Fi credentials | Credentials in a firmware image end up in CI artifacts and release downloads. |
| HTTPS-only by default, `insecure-lab` feature for the lab | Makes the safe path the default and the unsafe path an explicit, visible build choice. |
| SNTP before TLS | Certificate validity cannot be enforced without a clock. |
| `ldproxy` linker, firmware-only `build-std` aliases (`cargo fw`) | Standard esp-rs linker setup; keeps the unstable Cargo feature out of host tests, clippy and rustfmt. |
| Stable Rust with `RUSTC_BOOTSTRAP=1` for the firmware build step | The target is Tier 3, so `std` is built from source. The exception is scoped to one step and recorded in `BUILD-INFO.txt`; a pinned nightly is the documented fallback. |
| ESP-IDF v6.0.3 with newlib, not 6.1.1 or picolibc | The locked `esp-idf-sys` 0.38 documents compatibility with ESP-IDF 6.0; 6.1 support arrives with the 0.39 line, which `esp32-nimble` 0.13 cannot use yet. |

## Interfaces

BLE: [`contracts/ble-provisioning-contract.json`](../contracts/ble-provisioning-contract.json).
Telemetry and collector TLS policy: [`contracts/http-telemetry-contract.json`](../contracts/http-telemetry-contract.json).
NVS namespace `app_cfg`, keys `wifi_ssid`, `wifi_pass`, `wifi_mode`, `telem_url`, `prov_done` (plaintext unless
flash/NVS encryption is enabled).
