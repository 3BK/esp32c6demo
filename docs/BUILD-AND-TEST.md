# Build and test

## Pinned toolchain and tools

| Item | Pin | Where | Note |
|------|-----|-------|------|
| Rust | `nightly-2026-09-05` | `rust-toolchain.toml`, `RUST_TOOLCHAIN` in `build.yml` | Carried over from the original workflow. `riscv32imac-esp-espidf` is a Tier-3 target and needs nightly with `rust-src`. |
| ESP-IDF | `v5.5.5` | `.cargo/config.toml` (`ESP_IDF_VERSION`) | Chosen from the versions the esp-rs template and CI currently list as stable. Unpinned, `esp-idf-sys` picks its own default and builds drift. |
| `ldproxy` | `0.3.5` | `build.yml` | Linker proxy required by `esp-idf-sys`/`embuild`. |
| `espflash` | `4.7.0` | `build.yml` | Builds the flash images (needs rustc 1.95 or newer to compile from source). |
| `cargo-audit` | `0.23.0` | `build.yml` | RustSec advisory check of `Cargo.lock`. |
| GitHub Actions | `actions/checkout@v7`, `actions/cache@v5`, `actions/upload-artifact@v7`, `dtolnay/rust-toolchain@master` | `build.yml` | Tracked by Dependabot. Pin to full commit SHAs for stricter supply-chain control (see below). |

`ldproxy`, `espflash` and `cargo-audit` are installed from the temp directory in CI so the repository's
`rust-toolchain.toml` does not apply to them.

## Build the firmware

```bash
cargo install ldproxy espflash --locked
cargo build --locked --release
```

- The first build downloads and compiles ESP-IDF through `embuild` into `.embuild/` (10-20 minutes, several GB).
- `sdkconfig.defaults` is applied automatically; the generated `sdkconfig` is git-ignored.
- Binary: `target/riscv32imac-esp-espidf/release/esp32c6-freertos-demo`.
- Flash and monitor: `espflash flash --monitor --chip esp32c6 <binary>` (or `cargo run --release`, which uses the configured runner).
- Lab build with open Wi-Fi and HTTP allowed: add `--features insecure-lab`. Never publish such a build.

## Unit tests (host, no hardware)

```bash
cargo test --target x86_64-unknown-linux-gnu --lib --tests
cargo test --target x86_64-unknown-linux-gnu --features insecure-lab --lib --tests   # lab policy branches
```

Why an explicit `--target`: `.cargo/config.toml` defaults to the ESP-IDF target. The ESP-IDF crates are
target-specific dependencies and `build.rs` only calls `embuild` for ESP-IDF, so host builds need no
ESP-IDF toolchain. Because the config enables `build-std`, the host build compiles `std` from `rust-src`
too, which adds a minute on first use.

### Where tests live and how they are named

| File | Covers |
|------|--------|
| `tests/provisioning_validation.rs` | SSID, passphrase and URL validation |
| `tests/config_updates.rs` | untrusted writes, revisions, NVS restore, redaction |
| `tests/telemetry_and_status.rs` | status strings, security selection, payload, redaction, posting policy |
| `tests/contract_consistency.rs` | Rust constants versus the JSON contracts |
| `tests/common/mod.rs` | synthetic fixtures only |

Rules: no `#[cfg(test)]` modules in `src/` (CI fails if one appears); every test is named
`req_<area>_<nnn>_<behaviour>` and listed in
[REQUIREMENTS-TRACEABILITY.md](REQUIREMENTS-TRACEABILITY.md); fixtures are synthetic (`.test` hosts,
documentation addresses, generated strings).

### Keeping code-quality scanners quiet

`sonar-project.properties` separates production code from tests (`sonar.sources=src`,
`sonar.tests=tests`) and excludes tests from duplication analysis. Production code contains no
hard-coded credentials, IP addresses or cleartext URLs (`validate_contracts.py` enforces this), so
anything a scanner still reports in `tests/` is test data. The same file is a starting point for other
scanners; adapt the keys to yours.

Optional coverage for the scanner (not wired into CI):
`cargo llvm-cov --lib --tests --target x86_64-unknown-linux-gnu --lcov --output-path coverage/lcov.info`.

## CI jobs (`.github/workflows/build.yml`)

Triggers: push to `main`, pull requests, manual dispatch. Permissions: `contents: read` only.

| Job | What it does | Blocking |
|-----|--------------|----------|
| `contracts` | `scripts/validate_contracts.py`: JSON contracts, Rust constants, lockfile versus manifest, traceability, hygiene rules | yes |
| `host-tests` | rustfmt and clippy (advisory), unit tests with default features and with `insecure-lab` | tests: yes |
| `audit` | `cargo-audit` against `Cargo.lock` | yes |
| `firmware` | `cargo build --locked --release`, flash images, `Cargo.lock` copy, `BUILD-INFO.txt`, `SHA256SUMS`, artifact upload | yes (needs `contracts` and `host-tests`) |

Artifact `esp32c6-freertos-demo-firmware` (14 days): `.elf`, `-app.bin`, `-merged-0x0.bin` (flash at
offset `0x0`), `Cargo.lock`, `BUILD-INFO.txt`, `SHA256SUMS`.

Making rustfmt and clippy blocking: remove `continue-on-error` from those two steps once they pass on
your runners. They are advisory initially because the package could not be run through them before
hand-off.

Hardening the pipeline further: replace action tags with full commit SHAs (`gh api repos/OWNER/REPO/commits/TAG --jq .sha`
for each action, keep the tag in a comment), and keep Dependabot enabled so the SHAs are updated by pull request.
`dtolnay/rust-toolchain@master` is the documented form for an explicit toolchain input; the alternative is
to install the toolchain with `rustup toolchain install` in a `run` step.

### Object format (SHA-1 or SHA-256 repositories)

The original workflow set `GIT_DEFAULT_HASH: sha256` for the whole job. That variable makes `git init`
create SHA-256 repositories, which is wrong for checking out an existing SHA-1 repository and unnecessary
for a SHA-256 one: GitHub added SHA-256 repositories in public preview on 3 December 2026, existing
repositories stay SHA-1, and `actions/checkout` has handled `git init` for SHA-256 repositories since v6.0.3.
The variable was removed; the `contracts` job and `BUILD-INFO.txt` record the repository's actual object
format. Do not assume 40-character commit IDs in scripts.

## Engineering practices

Aligned with, not certified against:

| Practice | How it is applied here |
|----------|------------------------|
| IEEE/ISO 12207 life cycle | requirements (RTM) -> architecture -> implementation -> verification -> maintenance (CHANGELOG, Dependabot) |
| IEEE/ISO 29148 requirements | uniquely identified, verifiable requirements with owners and methods in the RTM |
| ISO/IEC/IEEE 42010 architecture | [ARCHITECTURE.md](ARCHITECTURE.md) with context, behaviour and decisions |
| IEEE 1012 V&V | unit tests, contract validation, CI gates, hardware acceptance tests |
| Configuration management (IEEE 828 / ISO 10007) | locked dependencies, pinned toolchain and tools, checksums and build record per artifact |
| IEEE 1028 reviews | pull request template with a security and traceability checklist |

## Troubleshooting

| Symptom | Likely cause and fix |
|---------|----------------------|
| `error: the lock file needs to be updated but --locked was passed` | `Cargo.toml` changed without `Cargo.lock`. Run `cargo update -w`, commit the lock file; `validate_contracts.py` also reports version drift. |
| `linker ldproxy not found` | `cargo install ldproxy --locked`, and make sure `~/.cargo/bin` is on `PATH`. |
| `can't find crate for std` / build-std errors | The pinned nightly is not installed or lacks `rust-src`: `rustup toolchain install nightly-2026-09-05 -c rust-src`. Newer `rustup` no longer installs the toolchain named in `rust-toolchain.toml` implicitly. |
| ESP-IDF download or clone fails | Network or proxy; re-run, or set `ESP_IDF_TOOLS_INSTALL_DIR` to a persistent location. |
| Host tests try to build ESP-IDF | The `--target` flag is missing; pass the host triple. |
| Wi-Fi does not start after provisioning | Passphrase rejected (see the console for the warning), or the access point uses a mode this client configuration does not support (for example an Enterprise/802.1X network). |

## Verification status of this package at hand-off

Run before delivery: `scripts/validate_contracts.py` (all checks passed), parsing of every TOML, YAML and JSON file,
a line-by-line reference model of the validation logic against the test vectors, and a manual review of the Rust.
**Not run** (no Rust toolchain or network access in the authoring environment): `cargo build`, `cargo test`,
`cargo clippy`, `cargo fmt`, the ESP-IDF build, the GitHub Actions workflow, and any hardware test. Expect to
confirm these on the first CI run; the likeliest small fixes are formatting, a clippy nit, or an API detail in
`src/firmware.rs` (`esp32-nimble` security calls, `esp-idf-svc` SNTP and HTTP configuration).
