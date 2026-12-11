# Requirements traceability

Practice: IEEE/ISO/IEC 29148 (requirements), IEEE 1012 (verification and validation).
Every requirement has an ID, an implementation location and a verification method.
`scripts/validate_contracts.py` fails CI if a test named here does not exist, or if a
`req_*` test exists that is not listed here.

Verification methods: **T** = automated unit test on the build host (`tests/`),
**C** = CI check, **I** = inspection (code review), **H** = hardware acceptance test
(see [OPERATIONS.md](OPERATIONS.md#hardware-acceptance-tests)).

## Provisioning input

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-PROV-001 | An SSID is at most 32 bytes with no control characters; surrounding whitespace is trimmed; an empty value clears it. | `config::validate_ssid`, `normalize_ssid` | T: `req_prov_001_ssid_accepts_empty_and_up_to_32_bytes`, `req_prov_001_ssid_rejects_overlong_and_control_characters`, `req_prov_001_ssid_is_trimmed`, `req_prov_005_ssid_can_be_cleared` |
| REQ-PROV-002 | A passphrase is 8-63 printable ASCII characters or exactly 64 hex digits; only trailing CR/LF is trimmed; an empty passphrase (open network) is rejected unless built with `insecure-lab`. | `config::validate_passphrase`, `normalize_password` | T: `req_prov_002_passphrase_accepts_wpa_lengths_and_hex_psk`, `req_prov_002_passphrase_rejects_bad_length_and_characters`, `req_prov_002_passphrase_trims_only_line_endings`, `req_prov_002_empty_passphrase_policy` |
| REQ-PROV-003 | The telemetry URL is empty (telemetry off) or an `https://` URL of at most 255 printable ASCII bytes with a well-formed host and port and no embedded credentials. Plain HTTP only with `insecure-lab`. | `config::validate_telemetry_url` | T: `req_prov_003_url_accepts_https_forms`, `req_prov_003_empty_url_disables_telemetry`, `req_prov_003_url_rejects_other_schemes_and_schemeless_input`, `req_prov_003_url_rejects_markdown_link_artifact`, `req_prov_003_http_scheme_policy`, `req_prov_003_url_rejects_embedded_credentials`, `req_prov_003_url_rejects_malformed_authority`, `req_prov_003_url_rejects_whitespace_and_non_ascii`, `req_prov_003_url_length_limit_matches_nvs_buffer` |
| REQ-PROV-004 | A BLE write larger than 512 bytes, not valid UTF-8, or failing validation is rejected and leaves the configuration unchanged. | `RuntimeConfig::apply_update`; `bind_config_write` rejects the ATT write | T: `req_prov_004_oversized_payload_is_rejected_without_state_change`, `req_prov_004_non_utf8_payload_is_rejected_without_state_change`, `req_prov_004_invalid_values_are_rejected_without_state_change`; H: HAT-3 |
| REQ-PROV-005 | An accepted change bumps the revision and marks the configuration dirty; a write that changes nothing does not (no forced Wi-Fi restarts); the revision counter wraps without panicking. | `RuntimeConfig::apply_update` | T: `req_prov_005_changed_write_bumps_revision_and_marks_dirty`, `req_prov_005_unchanged_write_does_not_bump_revision`, `req_prov_005_revision_wraps_without_panic` |
| REQ-PROV-006 | Values read back from NVS that fail validation are ignored; they never prevent boot. | `RuntimeConfig::from_stored`; `firmware::load_config` | T: `req_prov_006_stored_values_are_loaded_when_valid`, `req_prov_006_stored_invalid_values_are_ignored_not_fatal`, `req_prov_006_missing_or_empty_stored_values_mean_unset` |

## Security

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-SEC-001 | Passphrases never appear in logs; telemetry URLs are logged as scheme and host only. | manual `Debug` for `RuntimeConfig`; `telemetry::redact_url` | T: `req_sec_001_debug_output_redacts_secrets`, `req_sec_001_redact_url_keeps_only_scheme_and_host`; I |
| REQ-SEC-002 | The station does not join an open network and does not start without a valid passphrase, unless built with `insecure-lab`. | `status::select_security`; `firmware::apply_wifi_config_if_needed` | T: `req_sec_002_security_selection`; I |
| REQ-SEC-003 | An `https://` telemetry POST is not attempted until SNTP has synchronised the clock. | `telemetry::should_post_telemetry`; `EspSntp` in `firmware::run` | T: `req_sec_003_posting_policy`; H: HAT-6 |
| REQ-SEC-004 | All GATT characteristics require an encrypted and authenticated link (LE Secure Connections, MITM, bonding, random per-boot passkey). | `firmware::configure_ble_security`, `secure_*` property helpers, `sdkconfig.defaults` | C: contract check of `*_ENC`/`*_AUTHEN` properties; I; H: HAT-1, HAT-2 |
| REQ-SEC-005 | Telemetry uses HTTPS with server certificate validation against the ESP-IDF certificate bundle, a 10 s timeout, and treats only 2xx as success. | `firmware::post_telemetry`; `sdkconfig.defaults`; contract `transport` block | C: contract check; I; H: HAT-5 |
| REQ-SEC-006 | No Wi-Fi credentials or site configuration are compiled into the firmware or published in CI artifacts. | `firmware.rs` has no build-time configuration | C: `validate_contracts.py` hygiene check; H: HAT-8 |
| REQ-SEC-007 | No remotely supplied value can terminate the main loop or prevent boot. | error handling in `firmware::run`; REQ-PROV-004/006 | I; H: HAT-3 |

## Telemetry, status and contracts

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-TEL-001 | The payload is `{"device":<id>,"tick":<u32>}` and the device identifier cannot break out of the JSON string. | `telemetry::build_telemetry_payload` | T: `req_tel_001_payload_matches_contract`, `req_tel_001_payload_sanitises_device_identifier` |
| REQ-TEL-002 | Only HTTP 2xx counts as delivered. | `telemetry::is_success_status` | T: `req_tel_002_only_2xx_is_success` |
| REQ-STA-001 | The Wi-Fi status characteristic only ever carries the values listed in the BLE contract. | `status::format_wifi_status` | T: `req_sta_001_status_strings_match_contract` |
| REQ-CON-001 | Rust constants and the JSON contracts agree. | `src/contract.rs`, `contracts/*.json` | T: `req_con_001_ble_contract_lists_every_identifier`, `req_con_001_contract_versions_match`, `req_con_001_limits_match`, `req_con_001_telemetry_contract_names_the_device`; C: `validate_contracts.py` |

## Build and process

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-BLD-001 | Builds are reproducible: pinned stable Rust, pinned ESP-IDF, pinned tools and runner image, `--locked` dependencies, checksums and a build record (toolchain, ESP-IDF, features) for every artifact. | `rust-toolchain.toml`, `.cargo/config.toml`, `build.yml` | C: `validate_contracts.py` |
| REQ-BLD-002 | Unit tests live under `tests/`, not in production sources; `insecure-lab` is never enabled for the release build. | repository layout | C: `validate_contracts.py` hygiene check |
| REQ-BLD-003 | The dependency set resolves to one `esp-idf-sys`, `esp-idf-hal` and `esp-idf-svc`; the versions used are documented with the reason for any newer release not being used; the stable-toolchain exception (`RUSTC_BOOTSTRAP`) is confined to the firmware build step. | `Cargo.toml`, `Cargo.lock`, `docs/BUILD-AND-TEST.md`, `build.yml` | C: `validate_contracts.py` |
| REQ-BLD-004 | The generated `sdkconfig` contains the security-relevant settings (Secure Connections only, certificate bundle, newlib); the build fails otherwise. | `sdkconfig.defaults`, `build.yml` | C: CI step; H: HAT-2, HAT-9 |
| REQ-OPS-001 | Provisioning, factory reset and incident steps are documented. | [OPERATIONS.md](OPERATIONS.md) | I |
