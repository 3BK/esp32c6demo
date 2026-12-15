# Architecture

Practice: ISO/IEC/IEEE 42010 (views and viewpoints), STAMP/STPA for the control structure
([STPA-ANALYSIS.md](STPA-ANALYSIS.md)). Version 0.9.0 replaces the ESP-IDF / FreeRTOS runtime of 0.8.0 with
**`esp-hal`, `esp-rtos` and the Embassy executor**. Nothing of the firmware layer described here has been
compiled or run; see [BUILD-AND-TEST.md](BUILD-AND-TEST.md#what-was-and-was-not-verified).

## Context

```mermaid
flowchart LR
    Client["BLE client<br/>(phone or laptop, first use only)"] -- "LE Secure Connections,<br/>passkey on the serial console" --> BLE
    subgraph Device["ESP32-C6 firmware (esp-hal + esp-rtos + Embassy executor)"]
        BLE["ble task<br/>trouble-host GATT server"]
        CTRL["control task<br/>advertising decision, status,<br/>clean-up after a connection"]
        PROV["Provisioning<br/>(library: validation, write-once lifecycle,<br/>staged commit)"]
        VAULT["HmacVault (library) over<br/>HMAC peripheral + eFuse key + RNG"]
        STORE["ConfigStore (library)<br/>two flash slots + KEK handle sector"]
        WIFI["wifi task + net task<br/>esp-radio, embassy-net"]
        TEL["telemetry task<br/>SNTP, HTTPS (mbedtls-rs)"]
        HMI["hmi task<br/>BOOT button, indicator,<br/>personality reset"]
        SUP["supervisor task<br/>feeds the hardware watchdog<br/>only while all tasks report"]
    end
    BLE --> PROV
    CTRL --> PROV
    PROV --> VAULT
    PROV --> STORE
    WIFI --> AP["Wi-Fi access point /<br/>RADIUS (EAP-TLS)"]
    TEL --> Collector["Telemetry collector<br/>(HTTPS)"]
    HMI -- "hold 10 s" --> STORE
    HMI --> VAULT
    SUP -. "liveness of every task" .-> CTRL
```

## Design decisions (what 0.9.0 changed, and why)

| Decision | Reason |
|----------|--------|
| Bare metal on `esp-hal`; Embassy executor on `esp-rtos`; **no FreeRTOS and no ESP-IDF** | The requirement of this release. FreeRTOS belongs to ESP-IDF; the Rust bare-metal stack has its own scheduler (`esp-rtos`) and Embassy executors. |
| One thread-mode executor; tasks are `async` | One cooperative scheduler is simpler to reason about than preemptive threads with shared state. Its hazard is **starvation**: a task that never awaits stops all others (UCA-3.24). Hence the stepped commit, the liveness supervisor and the watchdog. |
| The key decryption is a resumable state machine | 10 000 PBKDF2-HMAC-SHA-512 iterations are seconds of work on this core; the 0.8.0 design ran them inside the BLE callback. REQ-EMB-001/002/003. |
| ESP-TEE replaced by an **eFuse-rooted vault** (`hmac_vault.rs`) | ESP-TEE is an ESP-IDF component that runs next to a FreeRTOS application; `esp-hal` has no counterpart. The HMAC peripheral with an eFuse key is what the chip offers without ESP-IDF. See [KEY-PROTECTION.md](KEY-PROTECTION.md). |
| NVS replaced by a **two-slot flash store** (`kvstore.rs`) | NVS is an ESP-IDF C library. The new store is 400 lines of `no_std` Rust over the `embedded-storage` traits and is tested on the host with power-loss injection. |
| `esp32-nimble` and the raw NimBLE adapter replaced by **`trouble-host`** | NimBLE is bundled with ESP-IDF; `trouble-host` is the Embassy BLE host that runs on `esp-radio`'s controller. One adapter file, [`src/fw/ble.rs`](../src/fw/ble.rs). |
| The library is `no_std` + `alloc` | It runs unchanged on the chip and on the host test machine. |
| `riscv32imac-unknown-none-elf` (Tier 2) | No `build-std`, no `RUSTC_BOOTSTRAP`, no nightly, no C toolchain download. |

## Views

### Components

| Component | Where | Tested on the host |
|-----------|-------|--------------------|
| Validation, write-once lifecycle, staged commit | `config.rs`, `enterprise.rs`, `pem.rs`, `der.rs` | yes |
| GATT profile: access rules, ATT errors, write plan | `gatt.rs` | yes |
| Vault trait, record format, stepped key decryption | `vault.rs`, `pbes2.rs` | yes (known answers from OpenSSL and `hashlib`) |
| Vault backend: KEK from eFuse HMAC key and handle, AES-256-GCM | `hmac_vault.rs` | yes (test doubles for the hardware; known answer from `cryptography`) |
| Configuration store: two slots, CRC, marker last | `kvstore.rs`, `txn.rs` | yes (RAM NOR flash with power loss at every operation) |
| Pairing guard, reconnect back-off, reset hold timer | `guard.rs`, `reset.rs` | yes |
| Status strings, indicator, security selection | `status.rs` | yes |
| Telemetry payload, URL split, posting policy; SNTP codec and clock | `telemetry.rs`, `clock.rs` | yes |
| Task liveness for the watchdog | `watchdog.rs` | yes |
| Secrets: scrub-on-drop owners | `secret.rs` | yes |
| Firmware wiring | `src/main.rs`, `src/fw/*.rs` | **no** (hardware) |

### Tasks (firmware)

| Task | File | Loop | Blocks the executor? |
|------|------|------|----------------------|
| control | `fw/control.rs` | every 500 ms | never (short locks) |
| ble | `fw/ble.rs` | advertise, accept, serve | the commit's flash write (R42), otherwise yields at least every `PBKDF2_SLICE_ITERATIONS` iterations |
| net, wifi | `fw/wifi.rs` | connect with back-off; reports every second | no (async radio calls) |
| telemetry | `fw/telemetry.rs`, `fw/https.rs` | every 2 s | no (async sockets, 30 s overall timeout) |
| hmi | `fw/hmi.rs` | every 100 ms | the reset's flash erase (R42) |
| supervisor | `fw/supervisor.rs` | every 1 s | no |

Every task calls `Shared::beat(task)` on each pass, including while it waits for a slow operation (they
wake at least once a second). The supervisor feeds the hardware watchdog (8 s) only while every task has
reported within 5 s ([`watchdog.rs`](../src/watchdog.rs)). A stuck task therefore ends in a chip reset,
which is the safe state: the configuration is in flash, secrets are in RAM only while in use.

### Locking and ordering

Shared state is in one `Shared` value (`fw/shared.rs`): `Provisioning`, the vault, the pairing guard and
the store behind Embassy async mutexes; flags and the status string behind short blocking sections. **The
lock order is provisioning, then vault, then store, everywhere**; no lock is held across a network await.
A commit in progress holds **no lock** while it decrypts the key (REQ-EMB-002) so the personality reset can
take the locks and the commit then abandons itself at its next slice.

### Resource ownership (RAII)

Rust has no async `Drop`, and with `panic = "abort"` no `Drop` runs on a panic. The ownership rules are
therefore stated precisely:

| Resource | Owner | Released by | Where |
|----------|-------|-------------|-------|
| A secret (passphrase, key text, opened DER) | `SecretString`, `SecretBytes` | zeroed on drop, never reallocated | `secret.rs` |
| A read or encode buffer that held a secret | `SecretBuf`, `SecretBytes` | zeroed on drop | `secret.rs`, `kvstore.rs` |
| The decrypted key while it is computed | `Pbkdf2Block` (pads and state) | zeroed on drop, also when abandoned | `pbes2.rs` |
| A KEK in RAM | `Kek` | zeroed on every path out of `seal` / `open` | `hmac_vault.rs` |
| A commit in progress | `PreparedCommit` | dropping abandons the work and scrubs; nothing was changed | `config.rs` |
| An uncommitted write | `Transaction` over `ImageStage` | rolled back on drop; a failed commit costs no flash write | `txn.rs`, `kvstore.rs` |
| A BLE connection | `ConnectionScope` | `Drop` raises a flag (also when the task is cancelled); the control task and the next connection clean up | `fw/shared.rs` |
| A GPIO pin | `esp-hal` `Output` / `Input` driver | owning the driver is owning the pin | `fw/hmi.rs` |
| The flash driver | `FlashHandle` over one locked driver | one driver call at a time | `fw/storage.rs` |
| The Wi-Fi station | the wifi task | an explicit protocol (`radio_stop`, `radio_stopped`), then the chip restarts | `fw/wifi.rs` |
| Enterprise key in the radio driver | the driver | **not scrubbable** (R33); the chip restarts at every personality reset | `fw/wifi.rs` |

### Provisioning and commit (sequence)

```mermaid
sequenceDiagram
    participant C as BLE client
    participant B as ble task
    participant P as Provisioning
    participant V as HmacVault
    participant S as ConfigStore
    participant X as control task
    C->>B: pair (passkey), write fields in chunks
    B->>P: plan_write, then stage (RAM only)
    C->>B: write kek-init
    B->>V: generate_kek (handle drawn into RAM, nothing in flash)
    C->>B: write commit
    B->>P: begin_commit (validate, start decryption, no lock held after)
    loop slices of PBKDF2_SLICE_ITERATIONS
        B->>B: step, beat, yield to the executor
    end
    B->>P: commit_prepared (generation unchanged?)
    P->>V: seal (derive KEK, AES-256-GCM once, handle to its flash sector)
    P->>S: persist_config (inactive slot, read back, marker last)
    P-->>B: locked
    Note over B,X: connection ends: ConnectionScope drop raises a flag,<br/>the control task discards staged values and an unused KEK
```

## Boundaries and trust

BLE radio range (first use only), Wi-Fi/LAN, collector network, USB/UART, JTAG and the BOOT button
(physical access), the CI/CD pipeline. See [SECURITY-AND-COMPLIANCE.md](SECURITY-AND-COMPLIANCE.md).

## Platform and versions

| Item | Choice | Evidence |
|------|--------|----------|
| Rust | stable 1.100.1, edition 2024 | `esp-radio` 1.0.0-rc.0 asks for 1.100.0 or newer (esp-hal release notes) |
| Target | `riscv32imac-unknown-none-elf` | Tier 2; used by the esp-hal examples |
| HAL, RTOS, radio | `esp-hal` 1.3, `esp-rtos` (Embassy feature), `esp-radio` 1.0.0-rc.0 | esp-hal repository and release notes, read 2026-12-14 |
| Executor, network, time | `embassy-executor` 0.10 (the one `esp-rtos` 0.5 runs), `embassy-net` 0.9, `embassy-time` 0.5 | the first `Cargo.lock`, corrected; [BUILD-AND-TEST.md](BUILD-AND-TEST.md#version-baseline-resolved-2026-12-14) |
| BLE host | `trouble-host` | the esp-hal `bas_peripheral` example |
| TLS | `mbedtls-rs` (Mbed TLS 3.x, `no_std` + `alloc`) | its README; C code underneath (R46) |
| Bootloader | the ESP-IDF second-stage bootloader that `espflash` writes | `esp-bootloader-esp-idf` and `esp_app_desc!` in the examples |

**RTOS note.** `esp-rtos` is not FreeRTOS: it is the scheduler of the Rust stack. If a requirement asks for
"no RTOS at all" that would be a different design (a single bare-metal executor without `esp-rtos`), which
`esp-radio` does not support (it needs the scheduler).

## Memory

The heap is two `esp_alloc` regions (64 KiB reclaimed RAM and 96 KiB) set in `fw/boot.rs`. The radio, TLS
buffers, the 16 KiB-store image and the commit all draw on it. The sizes are **not measured** (HAT-35); an
allocation failure panics and the chip resets.
