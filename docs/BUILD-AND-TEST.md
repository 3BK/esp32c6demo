# Build and test

## Version baseline (checked 2026-12-11)

"Latest stable" was applied to every component **that can coexist**. Where the latest release cannot
be used, the reason is in the last column. `scripts/validate_contracts.py` checks that the toolchain,
ESP-IDF version and locked crate versions listed here match the repository.

| Component | Used | Latest found | Why / note |
|-----------|------|--------------|------------|
| Rust (stable) | **1.100.1** | 1.100.1 (27 Nov 2026) | Pinned in `rust-toolchain.toml` and `RUST_TOOLCHAIN` in `build.yml`. 1.101 is due 24 Dec 2026. Rust edition 2024. |
| ESP-IDF (includes FreeRTOS and NimBLE) | **v6.0.3** | v6.1.1 (stable, 15 Nov 2026); v6.2-beta1 (pre-release) | The locked `esp-idf-sys` 0.38.1 documents "basic compatibility" with ESP-IDF 6.0; support for 6.1 is documented for the newer `esp-idf-sys` 0.39 line only. Try 6.1.1 with the workflow input or `ESP_IDF_VERSION=v6.1.1` (below). |
| FreeRTOS | as bundled with ESP-IDF v6.0.3 | n/a | FreeRTOS is not a separate dependency; its kernel version is whatever the pinned ESP-IDF ships (not independently verified here). |
| `esp-idf-svc` | **0.53.0** | 0.54.2 (26 Nov 2026) | Blocked by `esp32-nimble` (see below). |
| `esp-idf-sys` | **0.38.1** | 0.39.0 (23 Nov 2026) | Same. |
| `esp-idf-hal` | **0.47.0** | 0.48.0 (23 Nov 2026) | Same. |
| `esp32-nimble` | **0.13.0** | 0.13.0 (18 Sep 2026) | Latest. Depends on `esp-idf-svc ^0.53.0`. |
| `embedded-svc` | 0.29.0 | 0.29.0 (9 Mar 2026) | Latest. |
| `embuild` (build script) | 0.33.7 | 0.33.7 (20 Oct 2026) | Latest. Its `espidf` feature is enabled explicitly (see the E0433 row in the troubleshooting table). |
| `ldproxy` | 0.3.5 | 0.3.5 (16 Jul 2026) | Pinned in `build.yml`. |
| `espflash` | 4.7.0 | 4.7.0 (29 Oct 2026) | Pinned in `build.yml`; needs Rust 1.95 or newer to compile from source. |
| `cargo-audit` | 0.23.0 | 0.23.0 (10 Nov 2026) | Pinned in `build.yml`. |
| GitHub Actions | `actions/checkout@v7`, `actions/cache@v6`, `actions/upload-artifact@v7` | v7.0.1, v6.1.0, v7.0.2 | Major tags, tracked by Dependabot. |
| Runner image | `ubuntu-24.04` | `ubuntu-latest` is now 26.04 | Pinned on purpose: the ESP-IDF tooling creates a Python virtual environment from the system `python3`, and a newer system Python than the ESP-IDF release was tested with is a known way to break that step. |

Transitive crates are exactly those in `Cargo.lock` (unchanged from the uploaded original apart from the root
package version). Refresh them deliberately with `cargo update` and review the diff; Dependabot proposes updates.

### Why the `esp-idf-svc` 0.54 line is not used yet

`esp32-nimble` 0.13.0, the latest release and the only BLE GATT-server crate this project uses,
declares `esp-idf-svc = "^0.53.0"`. `esp-idf-svc` 0.54 requires `esp-idf-sys` 0.39, and `esp-idf-sys`
declares a Cargo `links` key, so Cargo refuses to put 0.38 and 0.39 in one build. The locked set
(svc 0.53.0, sys 0.38.1, hal 0.47.0, nimble 0.13.0) is therefore the newest one that resolves.
Dependabot is told to skip the 0.54 line (`.github/dependabot.yml`) and the validator fails if the
lock ever holds two `esp-idf-*` versions.

To move forward, one of these has to happen:

1. `esp32-nimble` publishes a release that accepts `esp-idf-svc` 0.54. Then bump the three `esp-idf-*`
   entries together, set `ESP_IDF_VERSION` to the newest stable ESP-IDF that `esp-idf-sys` 0.39 supports,
   run `cargo update`, remove the Dependabot ignore entries.
2. **Replace the BLE layer.** Done in 0.5.0 as an opt-in adapter on ESP-IDF's own NimBLE host (`--features
   ble-idf`, no BLE crate), behind a tested profile, with a gated cut-over. It has not been compiled or run, so it is
   not the default. Evidence, options considered and the procedure: [BLE-LAYER.md](BLE-LAYER.md). `nimble-rs`
   (`sysgrok/nimble-rs`) was evaluated and is **not** a drop-in: its documentation calls it a work in progress, async,
   with its own NimBLE host build. An earlier revision of this document described it as a newer wrapper of the same
   kind; that was wrong.
3. Patch `esp32-nimble` from a Git revision that already supports 0.54, if one exists (not checked; its `main`
   branch shows a recent "Update esp-idf version" commit).

## The stable toolchain and `RUSTC_BOOTSTRAP`

`riscv32imac-esp-espidf` is a **Tier-3** Rust target: no pre-built `std` exists, so Cargo builds `std`
from source with `-Zbuild-std`. That Cargo feature is unstable and is rejected by a stable Cargo.

This project builds with **stable Rust 1.100.1** by exporting `RUSTC_BOOTSTRAP=1` for the firmware build
only (`cargo fw`). The Rust project does not support `RUSTC_BOOTSTRAP` outside building the compiler and
standard library, so treat this as a deliberate, documented exception:

- It is scoped to one CI step and to the `cargo fw` command you type; host tests, clippy, rustfmt and
  `cargo-audit` run on plain stable.
- Everything else (the library crate, tests, edition 2024) uses only stable features.
- The firmware build records the exception in `BUILD-INFO.txt`.
- Not verified here: that this exact combination (stable 1.100.1, `RUSTC_BOOTSTRAP=1`, ESP-IDF 6.0.3,
  the locked crates) builds. The first CI run is the test.

**Fallback if the stable build fails:** use a pinned nightly. Run the workflow manually
(Actions > Build ESP32-C6 Firmware > Run workflow) with `rust_toolchain` set to a nightly date, or set
`channel = "nightly-YYYY-MM-DD"` in `rust-toolchain.toml` and `RUST_TOOLCHAIN` in `build.yml`. A nightly from
before 2026-10-08, for example `nightly-2026-09-05`, is a known starting point. Avoid nightlies from 2026-10-08
onward until rust-lang/rust#164177 is resolved: it reported an internal compiler error building `std` for this
target with `esp-idf-svc` 0.53.0 (open when checked, 11 Dec 2026). Check that issue before moving to Rust 1.101.

## Build the firmware

```bash
cargo install ldproxy espflash --locked        # one-time tools
export RUSTC_BOOTSTRAP=1                       # stable toolchain only; see above
cargo fw --locked                              # release build for the ESP target
cargo fw-flash                                 # build, flash and open the monitor
```

- `cargo fw`, `cargo fw-dev` and `cargo fw-flash` are aliases in `.cargo/config.toml`. They add the ESP target
  and `-Zbuild-std=std,panic_abort`.
- The first build downloads and compiles ESP-IDF through `embuild` into `.embuild/` (10-20 minutes, several GB).
- `sdkconfig.defaults` is applied automatically; the generated `sdkconfig` is git-ignored.
- Binary: `target/riscv32imac-esp-espidf/release/esp32c6-freertos-demo`.
- Lab build with open Wi-Fi and HTTP allowed: `cargo fw --features insecure-lab`. Never publish such a build.
- Experimental BLE adapter on ESP-IDF's own NimBLE host: `cargo fw --features ble-idf` (see [BLE-LAYER.md](BLE-LAYER.md)).

### Try a different ESP-IDF version

```bash
ESP_IDF_VERSION=v6.1.1 cargo fw --locked
```

The variable overrides `.cargo/config.toml`. In CI use the `esp_idf_version` input of the manual run.
After a change, rerun the hardware acceptance tests ([OPERATIONS.md](OPERATIONS.md)): ESP-IDF 6.x changed
Bluetooth, Mbed TLS and libc defaults, and a Kconfig symbol that no longer exists is ignored silently.
That is why CI checks the generated `sdkconfig` (below).

### C library: newlib, not picolibc

ESP-IDF 6 defaults to picolibc and the Rust `std` target then needs `--cfg espidf_picolibc`. This project
selects newlib in `sdkconfig.defaults` (`CONFIG_LIBC_NEWLIB=y`), the long-established combination, and CI
fails if the generated `sdkconfig` does not say so. To use picolibc instead, set `CONFIG_LIBC_PICOLIBC=y`,
add `"--cfg", "espidf_picolibc"` to the target `rustflags`, and re-test.

## Unit tests (host, no hardware, no ESP toolchain)

```bash
cargo test --lib --tests
cargo test --features insecure-lab --lib --tests      # lab policy branches
```

`.cargo/config.toml` has no default target and no `[unstable]` table, so these commands run unchanged on
Linux, macOS and Windows. The ESP-IDF crates are target-specific dependencies and `build.rs` only calls
`embuild` for ESP-IDF.

### Where tests live and how they are named

| File | Covers |
|------|--------|
| `tests/provisioning_validation.rs` | SSID, passphrase, Wi-Fi mode and URL validation |
| `tests/provisioning_lifecycle.rs` | staging, commit, write-once lock, loading from storage, staged values dying with the connection, commit readiness, read-back match, wipe, redaction |
| `tests/gatt_profile.rs` | BLE profile: access rules, link security, ATT error mapping, commit flow, UUID parsing, enterprise upload through the profile |
| `tests/enterprise_credentials.rs` | PEM and base64 strictness, DER certificate and key checks against real OpenSSL output, truncation and corruption sweeps, identity and passphrase rules |
| `tests/enterprise_provisioning.rs` | enterprise modes, chunked upload, credential mix, persistence round trip, locking, redaction, trust anchors |
| `tests/resilience.rs` | pairing lock-out and reconnect back-off |
| `tests/factory_reset.rs` | button-hold timer, including the 100 ms HMI sampling rate |
| `tests/telemetry_and_status.rs` | status strings, indicator pattern, security selection, payload, redaction, posting policy |
| `tests/contract_consistency.rs` | Rust constants versus the JSON contracts, ATT codes, indicator pin |
| `tests/common/mod.rs`, `tests/common/pki.rs` | synthetic fixtures only; `pki.rs` holds a throw-away OpenSSL-generated P-384 hierarchy and the negative cases (private-key armour is assembled at run time) |

Rules: no `#[cfg(test)]` modules in `src/` (CI fails if one appears); every test is named
`req_<area>_<nnn>_<behaviour>` and listed in [REQUIREMENTS-TRACEABILITY.md](REQUIREMENTS-TRACEABILITY.md);
fixtures are synthetic (`.test` hosts, documentation addresses, generated strings).

### Keeping code-quality scanners quiet

`sonar-project.properties` separates production code from tests (`sonar.sources=src`, `sonar.tests=tests`)
and excludes tests from duplication analysis. Production code contains no hard-coded credentials, IP addresses
or cleartext URLs (`validate_contracts.py` enforces this), so anything a scanner still reports in `tests/` is
test data. Adapt the keys to your scanner. Optional coverage (not wired into CI):
`cargo llvm-cov --lib --tests --lcov --output-path coverage/lcov.info`.

## CI jobs (`.github/workflows/build.yml`)

Triggers: push to `main`, pull requests, manual dispatch (inputs: `esp_idf_version`, `rust_toolchain`).
Permissions: `contents: read` only. Runner: `ubuntu-24.04`.

| Job | What it does | Blocking |
|-----|--------------|----------|
| `contracts` | `scripts/validate_contracts.py`: contracts, Rust constants, lockfile versus manifest, single `esp-idf-*` versions, toolchain and ESP-IDF pins versus docs, workflow policy, `unsafe` hygiene, CNSA documentation, traceability | yes |
| `host-tests` | rustfmt and clippy (advisory), unit tests with default features and with `insecure-lab` | tests: yes |
| `audit` | `cargo-audit` against `Cargo.lock` | yes |
| `firmware` (matrix) | resolves and validates the version inputs, installs the toolchain, caches ESP-IDF and tools, `cargo fw --locked`, **verifies the generated `sdkconfig`**, flash images, SHA-384 and SHA-256 checksums, build record, artifact upload. **Two entries:** the default `esp32-nimble` adapter (blocking) and the experimental raw-NimBLE adapter (`--features ble-idf`: `continue-on-error`, no images, no upload) | default entry: yes (needs `contracts` and `host-tests`) |

### The `sdkconfig` check (three tiers)

Kconfig silently ignores unknown symbols, so the firmware job inspects the generated `sdkconfig`:

| Tier | Settings | Result |
|------|----------|--------|
| Required | `CONFIG_BT_NIMBLE_ENABLED=y`, `CONFIG_BT_NIMBLE_SM_SC=y`, `# CONFIG_BT_NIMBLE_SM_LEGACY is not set`, `CONFIG_MBEDTLS_CERTIFICATE_BUNDLE=y`, `CONFIG_LIBC_NEWLIB=y` | build fails if absent |
| Forbidden | `BT_NIMBLE_SM_LEGACY`, `BT_NIMBLE_NVS_PERSIST` (no persisted BLE bonds), `MBEDTLS_CHACHA20_C`, `MBEDTLS_POLY1305_C`, `MBEDTLS_SSL_PROTO_DTLS`, `MBEDTLS_SSL_RENEGOTIATION` | build fails if `=y`; "confirmed off" if explicitly unset; a notice if the symbol does not exist in this ESP-IDF |
| Advisory | NimBLE security, a single BLE connection (`CONFIG_BT_NIMBLE_MAX_CONNECTIONS=1`), TLS 1.2 and 1.3, client-only TLS, WPA3 SAE, time and date checks, panic-reboot | warning if absent |

A "does not exist" notice means the setting has no effect to check, not that the behaviour is as intended:
ESP-IDF 6 uses Mbed TLS 4, whose symbol set differs from 5.x. The evidence for the negotiated TLS suite is the
handshake capture in HAT-5.

Artifact `esp32c6-freertos-demo-firmware` (14 days): `.elf`, `-app.bin`, `-merged-0x0.bin` (flash at offset
`0x0`), `Cargo.lock`, `BUILD-INFO.txt` (commit, toolchain, ESP-IDF version, tools, features), `SHA384SUMS`
(CNSA 1.0 hash, use this one) and `SHA256SUMS` (convenience).

Making rustfmt and clippy blocking: remove `continue-on-error` from those two steps once they pass.

Hardening the pipeline further: replace action tags with full commit SHAs (`gh api repos/OWNER/REPO/commits/TAG --jq .sha`
for each action, tag kept in a comment) and keep Dependabot enabled so the SHAs are updated by pull request.

### Object format (SHA-1 or SHA-256 repositories)

The original workflow set `GIT_DEFAULT_HASH: sha256` for the whole job. That variable makes `git init` create
SHA-256 repositories, which is wrong for checking out an existing SHA-1 repository and unnecessary for a SHA-256
one: GitHub added SHA-256 repositories in public preview on 3 December 2026 and existing repositories stay SHA-1.
The variable was removed; the `contracts` job and `BUILD-INFO.txt` record the repository's actual object format.
Do not assume 40-character commit IDs in scripts.

## Engineering practices

Aligned with, not certified against:

| Practice | How it is applied here |
|----------|------------------------|
| IEEE/ISO 12207 life cycle | requirements (RTM) -> architecture -> implementation -> verification -> maintenance (CHANGELOG, Dependabot) |
| IEEE/ISO 29148 requirements | uniquely identified, verifiable requirements with methods in the RTM, generated from test names |
| ISO/IEC/IEEE 42010 architecture | [ARCHITECTURE.md](ARCHITECTURE.md) with context, state machine, behaviour and decisions |
| IEEE 1012 V&V | unit tests, contract validation, CI gates, hardware acceptance tests |
| Configuration management (IEEE 828 / ISO 10007) | locked dependencies, pinned toolchain, ESP-IDF and tools, checksums and build record per artifact |
| IEEE 1028 reviews | pull request template with a security, cryptography and traceability checklist |

## Troubleshooting

| Symptom | Likely cause and fix |
|---------|----------------------|
| `the -Z flag is only accepted on the nightly channel` | `RUSTC_BOOTSTRAP=1` is not exported for the `cargo fw` command (stable toolchain). Or use a nightly (see above). |
| `failed to select a version ... links = "esp-idf-sys"` or two `esp-idf-sys` versions | An `esp-idf-*` crate was bumped alone, or past what `esp32-nimble` allows. Revert to the pinned set. |
| `the lock file needs to be updated but --locked was passed` | `Cargo.toml` changed without `Cargo.lock`. Run `cargo update -w`, commit the lock file; `validate_contracts.py` also reports version drift. |
| `linker ldproxy not found` | `cargo install ldproxy --locked`, and put `~/.cargo/bin` on `PATH`. |
| `can't find crate for std` / build-std errors | The toolchain lacks `rust-src`: `rustup toolchain install 1.100.1 -c rust-src`. Newer `rustup` does not install the toolchain named in `rust-toolchain.toml` automatically. |
| `libc/esp-idf-sys ... mismatch` | esp-idf-sys compares its symbol expectations with the `libc` crate; run `cargo update -p libc` and rebuild. |
| libc or time_t type errors with ESP-IDF 6.x | The libc selection does not match: keep `CONFIG_LIBC_NEWLIB=y`, or follow the picolibc steps above. |
| ESP-IDF install or Python virtual-environment step fails | A system Python newer than the ESP-IDF release supports (do not use `ubuntu-latest`); or a network issue. Set `ESP_IDF_TOOLS_INSTALL_DIR` to a persistent location. |
| `sdkconfig lacks required setting` / `forbidden setting` in CI | The setting did not reach the build, or a forbidden one is on: a renamed Kconfig symbol or an ESP-IDF version change. Fix `sdkconfig.defaults` for that ESP-IDF version. |
| Rust errors in `src/ble_wrapper.rs`, `src/ble_idf.rs` or `src/platform.rs` | These API uses could not be compiled here; the exact identifiers are listed in [BLE-LAYER.md](BLE-LAYER.md#identifiers-to-check-first-when-a-build-fails). Adjust that one file; the rules are in the library crate and do not depend on them. A `Send`/`Sync` error on `BleContext` means `EspNvsPartition` is not shareable between threads: wrap it in `Arc<Mutex<..>>` inside `BleContext`. |
| `error[E0433]: cannot find 'espidf' in 'embuild'` in `build.rs` on a host build (`cargo test`, `cargo clippy`) | The build script is compiled for the host, where esp-idf-sys is not in the graph and does not enable embuild's `espidf` feature. `[build-dependencies] embuild = { version = "0.33", features = ["espidf"] }` fixes it (0.6.0). The validator fails if the feature is missing (REQ-BLD-007). |
| Host tests try to build ESP-IDF | A `--target` for the ESP target was passed to `cargo test`; remove it. |
| Device boots into ROM download mode after a factory reset | The BOOT button was still held at restart. Release it when the console says so (GPIO9 low at reset selects download mode). |

## Verification status of this package at hand-off

Run before delivery: `scripts/validate_contracts.py` (all checks passed, and fail on injected defects), parsing of
every TOML, YAML and JSON file, execution of the workflow's shell logic against sample inputs, a Python reference
model of the validation and lifecycle logic checked against the same vectors as the unit tests, and a manual review
of the Rust.

**Not run** (no Rust toolchain or network access in the authoring environment): `cargo build`, `cargo test`,
`cargo clippy`, `cargo fmt`, the ESP-IDF build, the GitHub Actions workflow, and any hardware test. In particular
unverified: the stable-plus-`RUSTC_BOOTSTRAP` build; ESP-IDF 6.0.3 with the locked crate set; that every Kconfig
symbol in `sdkconfig.defaults` exists in ESP-IDF 6.0.3; the whole raw-NimBLE adapter and `platform.rs`; in the
default adapter `BLEConnDesc::encrypted()`/`authenticated()`, `AuthReq::Mitm`/`Sc` and `BLEAdvertising::stop()`; and in
`firmware.rs` passing `None` as the Wi-Fi NVS partition and the `esp-idf-svc` SNTP and HTTP configuration. The Rust
test files were checked by reading and against a Python model of the logic, **not compiled**: expect the first
`cargo test` to report a few type or import errors that are quick to fix.

The Python models (kept out of the package) cover the lifecycle, GATT-profile, pairing-guard, back-off, status and
indicator logic and, new in 0.6.0, the PEM / base64 / DER credential validators, which were run against real OpenSSL
output (a P-384 hierarchy and 20 negative cases) before the Rust was written; `scripts/check_enterprise_credentials.py`
shares that logic and was run on good and bad credential sets. The Rust is a translation of the models and was
**not compiled**: expect a few type errors on the first `cargo test`.

Additionally unverified in 0.6.0: the enterprise supplicant calls and their length conventions, the three Wi-Fi
enterprise Kconfig symbols, `ClientConfiguration::pmf_cfg` / `PmfConfiguration::Capable { required }` of the `embedded-svc`
0.29 wrapper, `EspNvs::set_raw` / `get_raw` / `remove` as inherent methods taking `&self`, and the behaviour of the
whole path on hardware ([ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md), R31).

## Sources (read 11 Dec 2026)

- Rust releases: <https://doc.rust-lang.org/stable/releases.html>, <https://releases.rs/>
- Rust target documentation for `*-espidf` (Tier 3, build-std, libc flags): <https://doc.rust-lang.org/nightly/rustc/platform-support/esp-idf.html>
- ICE report: <https://github.com/rust-lang/rust/issues/164177>
- ESP-IDF releases: <https://release-notes.espressif.com/>, <https://docs.espressif.com/projects/esp-idf/en/stable/esp32/versions.html>
- `esp-idf-sys` changelog: <https://github.com/esp-rs/esp-idf/blob/master/esp-idf-sys/CHANGELOG.md>; crates: <https://lib.rs/crates/esp-idf-svc>, <https://lib.rs/crates/esp-idf-sys>, <https://lib.rs/crates/esp-idf-hal>
- `esp32-nimble` 0.13.0 dependencies: <https://docs.rs/esp32-nimble>
- Tools: <https://lib.rs/crates/ldproxy>, <https://crates.io/crates/espflash>, <https://docs.rs/crate/cargo-audit/latest>, <https://lib.rs/crates/embuild>
- Actions: <https://github.com/actions/checkout/releases>, <https://github.com/actions/upload-artifact/releases>, <https://github.com/actions/cache>
- Cryptography and Wi-Fi sources: see [CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md#sources)
- Note (checked 2026-12-11): the `esp-rs/esp-idf-svc` repository was archived on 19 Sep 2026 and is "now developed in the esp-rs/esp-idf monorepo, together with
  esp-idf-sys and esp-idf-hal" (<https://github.com/esp-rs/esp-idf-svc>). Releases still come from crates.io, which is what Dependabot and this
  project track; issues and pull requests belong in the monorepo.
- Enterprise Wi-Fi sources: [ENTERPRISE-WIFI.md](ENTERPRISE-WIFI.md#10-sources-read-2026-12-11)
- BLE layer sources: see [BLE-LAYER.md](BLE-LAYER.md#sources-read-2026-12-11); STPA sources: [STPA-ANALYSIS.md](STPA-ANALYSIS.md#8-references)
