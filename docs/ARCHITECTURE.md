# Architecture

Practice: ISO/IEC/IEEE 42010 style architecture description (stakeholders, views, decisions).

## Context

```mermaid
flowchart LR
    Client["BLE provisioning client<br/>(phone / laptop)"] -- "BLE, LE Secure Connections<br/>encrypted + authenticated" --> Dev
    subgraph Dev["ESP32-C6 firmware"]
        BLE["NimBLE GATT server"]
        CFG["RuntimeConfig<br/>(validation, revision)"]
        NVS[("NVS<br/>app_cfg")]
        WIFI["Wi-Fi station"]
        SNTP["SNTP"]
        HTTP["HTTPS client"]
        WRK["Worker task<br/>(tick every 2 s)"]
        BLE --> CFG
        CFG <--> NVS
        CFG --> WIFI
        WRK --> HTTP
        SNTP --> HTTP
    end
    WIFI -- "WPA2 or better" --> AP["Access point"]
    HTTP -- "HTTPS, TLS 1.2+<br/>cert validation" --> Collector["Telemetry collector"]
    SNTP -- "NTP" --> NTP["Time source"]
    Dev -. "UART console<br/>(passkey, logs)" .-> Operator["Operator"]
```

## Code structure

| Layer | Files | Rule |
|-------|-------|------|
| Pure logic (library) | `src/lib.rs`, `config.rs`, `contract.rs`, `status.rs`, `telemetry.rs` | No ESP-IDF types, `#![forbid(unsafe_code)]`, no logging, fully unit tested on the host. |
| Firmware wiring (binary) | `src/main.rs`, `src/firmware.rs` | Only compiled for `target_os = "espidf"`; calls the library for every decision; the only `unsafe` is one documented `esp_random` call. |
| Verification | `tests/` | Integration-style unit tests against the library's public API. |

Why: the original single `main.rs` mixed decisions and hardware access, so none of it could be tested
without a device, and tests lived inside the production file.

## Platform

| Layer | Component |
|-------|-----------|
| Hardware | ESP32-C6-DevKitC-1-N8 (RISC-V `riscv32imac`, 8 MB flash, Wi-Fi 6, BLE 5) |
| RTOS and SDK | ESP-IDF v6.0.3: FreeRTOS, lwIP, mbedTLS, NimBLE and the Wi-Fi stack as bundled in that release |
| Rust bindings | `esp-idf-sys` 0.38.1, `esp-idf-hal` 0.47.0, `esp-idf-svc` 0.53.0, `embedded-svc` 0.29.0, `esp32-nimble` 0.13.0 |
| Language | Rust 1.100.1 (stable), edition 2024; `std` built from source for the target |

Rust `std::thread` threads are FreeRTOS tasks, and the NimBLE host runs in its own FreeRTOS task. Versions
and the reasons behind them: [BUILD-AND-TEST.md](BUILD-AND-TEST.md#version-baseline-checked-2026-12-11).

## Runtime behaviour

```mermaid
sequenceDiagram
    participant C as BLE client
    participant D as Device
    participant N as NVS
    participant S as Collector
    D->>D: boot, load NVS (invalid values ignored)
    D->>D: random passkey -> UART console
    C->>D: pair (passkey), then write SSID / passphrase / URL
    D->>D: validate; reject with ATT error or update revision
    loop every 5 s (10 x 500 ms)
        D->>N: persist if dirty
        D->>D: apply Wi-Fi config if revision changed
        D->>D: (re)connect, publish status over BLE
        alt connected, URL set, time synced
            D->>S: POST {"device","tick"} over HTTPS
            S-->>D: 2xx
        end
    end
```

### Concurrency

- **Main task** (stack 8 KiB via `CONFIG_ESP_MAIN_TASK_STACK_SIZE`): GPIO4 toggle every 500 ms; service cycle every 5 s.
- **Worker thread** (`freertos_worker`, 8 KiB stack): increments a tick every 2 s and sends it over a bounded queue (depth 8, drops when full).
- **NimBLE host task**: runs the write callbacks, which only take the shared `Mutex<RuntimeConfig>`, validate, and return. A poisoned mutex is recovered rather than panicking.

### Failure handling

| Condition | Behaviour |
|-----------|-----------|
| Invalid BLE write | ATT write rejected, configuration unchanged, one warning logged (no value). |
| Invalid value found in NVS | Ignored with a warning; device boots unprovisioned for that field. |
| Wi-Fi configuration error | Logged once per revision; main loop continues. |
| Wi-Fi connection failure | Status `disconnected`, 2 s back-off, retry on the next cycle. |
| Telemetry failure or non-2xx | Warning logged; next tick is tried on the next cycle. |
| Panic or watchdog | Print and reboot (`CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT`). |

## Design decisions

| Decision | Reason |
|----------|--------|
| Authenticated BLE with a per-boot random passkey on the console | A headless DevKit has no display; the console is the out-of-band channel. Production units should use a different channel (see security doc). |
| No build-time Wi-Fi credentials | Credentials in a firmware image end up in CI artifacts and release downloads. |
| HTTPS-only by default, `insecure-lab` feature for the lab | Makes the safe path the default and the unsafe path an explicit, visible build choice. |
| SNTP before TLS | Certificate validity cannot be enforced without a clock. |
| Revision counter instead of callbacks into Wi-Fi | Keeps the BLE callback tiny and moves slow Wi-Fi work to the main task. |
| `ldproxy` linker, firmware-only `build-std` aliases (`cargo fw`) in `.cargo/config.toml` | Standard esp-rs linker setup; keeps the unstable Cargo feature out of host tests, clippy and rustfmt, which run on plain stable. |
| Stable Rust with `RUSTC_BOOTSTRAP=1` for the firmware build step | The target is Tier 3, so `std` is built from source. The exception is scoped to one step and recorded in `BUILD-INFO.txt`; a pinned nightly is the documented fallback. |
| ESP-IDF v6.0.3 with newlib, not 6.1.1 or picolibc | The locked `esp-idf-sys` 0.38 documents compatibility with ESP-IDF 6.0; 6.1 support arrives with the 0.39 line, which `esp32-nimble` 0.13 cannot use yet. Newlib avoids the `espidf_picolibc` libc flag. |

## Interfaces

BLE: [`contracts/ble-provisioning-contract.json`](../contracts/ble-provisioning-contract.json).
Telemetry: [`contracts/http-telemetry-contract.json`](../contracts/http-telemetry-contract.json).
NVS namespace `app_cfg`, keys `wifi_ssid`, `wifi_pass`, `telem_url` (plaintext unless NVS encryption is enabled).
