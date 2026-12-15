//! The firmware: `esp-hal` + `esp-rtos` + Embassy tasks. Compiled only for `target_os = "none"`.
//!
//! Which names in this directory were seen in the `esp-hal` repository's own examples (read
//! 2026-12-14) and which were not is stated at the top of each file. **Nothing here has been compiled
//! or run.** The rules (validation, lifecycle, the stepped commit, the GATT profile, the store, the
//! vault logic, liveness) are in the library crate and are tested on the host; these files are wiring.
//!
//! Tasks (one thread-mode executor; no task computes or blocks for longer than a slice without
//! awaiting, REQ-EMB-001):
//!
//! | Task | File | Reports to the supervisor as |
//! |------|------|------------------------------|
//! | control | `control.rs` | `Task::Control` |
//! | BLE host and GATT server | `ble.rs` | `Task::Ble` |
//! | Wi-Fi station | `wifi.rs` | `Task::Wifi` |
//! | SNTP and HTTPS telemetry | `telemetry.rs`, `https.rs` | `Task::Telemetry` |
//! | button and indicator, personality reset | `hmi.rs` | `Task::Hmi` |
//! | watchdog supervisor | `supervisor.rs` | (feeds the watchdog) |
pub mod ble;
pub mod control;
pub mod hmi;
pub mod https;
pub mod libc_shim;
pub mod shared;
pub mod storage;
pub mod supervisor;
pub mod telemetry;
pub mod vault_hw;
pub mod wifi;

mod boot;

pub use boot::run;
