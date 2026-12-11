# Requirements traceability

Practice: IEEE/ISO/IEC 29148 (requirements), IEEE 1012 (verification and validation).
Every requirement has an ID, an implementation location and a verification method. The test lists below are
generated from the test names. `scripts/validate_contracts.py` fails CI if a test named here does not exist, if a
`req_*` test exists that is not listed here, or if a `REQ-*` ID used in the source is not defined here.

Verification methods: **T** = automated unit test on the build host (`tests/`), **C** = CI check,
**I** = inspection (code review), **H** = hardware acceptance test
(see [OPERATIONS.md](OPERATIONS.md#hardware-acceptance-tests)).

## Provisioning

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-PROV-001 | An SSID is at most 32 bytes with no control characters; surrounding whitespace is trimmed; an empty value clears the staged SSID. | `config::validate_ssid`, `normalize_ssid` | T: `req_prov_001_ssid_accepts_empty_and_up_to_32_bytes`, `req_prov_001_ssid_rejects_overlong_and_control_characters`, `req_prov_001_ssid_is_trimmed` |
| REQ-PROV-002 | A passphrase is 8-63 printable ASCII characters, or exactly 64 hex digits (WPA2 only, see REQ-PROV-007); only trailing CR/LF is trimmed; an empty passphrase (open network) is rejected unless built with `insecure-lab`. | `config::validate_passphrase`, `normalize_password` | T: `req_prov_002_passphrase_accepts_wpa_lengths_and_hex_psk`, `req_prov_002_passphrase_rejects_bad_length_and_characters`, `req_prov_002_passphrase_trims_only_line_endings`, `req_prov_002_empty_passphrase_policy` |
| REQ-PROV-003 | The telemetry URL is an `https://` URL of at most 255 printable ASCII bytes with a well-formed host and port and no embedded credentials. Plain HTTP only with `insecure-lab`. An empty value clears the staged URL. | `config::validate_telemetry_url` | T: `req_prov_003_url_accepts_https_forms`, `req_prov_003_empty_url_is_unset`, `req_prov_003_url_rejects_other_schemes_and_schemeless_input`, `req_prov_003_url_rejects_markdown_link_artifact`, `req_prov_003_http_scheme_policy`, `req_prov_003_url_rejects_embedded_credentials`, `req_prov_003_url_rejects_malformed_authority`, `req_prov_003_url_rejects_whitespace_and_non_ascii`, `req_prov_003_url_length_limit_matches_nvs_buffer` |
| REQ-PROV-004 | A BLE write larger than 512 bytes, not valid UTF-8, or failing validation is rejected and leaves the state unchanged. | `Provisioning::stage`; `bind_config_write` rejects the ATT write | T: `req_prov_004_oversized_payload_is_rejected_without_state_change`, `req_prov_004_non_utf8_payload_is_rejected_without_state_change`, `req_prov_004_invalid_values_are_rejected_without_state_change`; H: HAT-3 |
| REQ-PROV-005 | Before commit, values are staged in RAM only; an identical write is a no-op; staged values can be corrected; nothing reaches flash or the Wi-Fi stack. | `Provisioning::stage` | T: `req_prov_005_staging_reports_changed_and_unchanged`, `req_prov_005_staged_values_can_be_corrected_before_commit`, `req_prov_005_empty_ssid_and_url_clear_the_staged_value` |
| REQ-PROV-006 | On boot the commit marker decides the state: no marker means unprovisioned (stray values ignored); marker and valid values mean locked; marker with missing or invalid values means faulted. A bad stored value never prevents boot. | `Provisioning::from_stored`; `firmware::load_provisioning` | T: `req_prov_006_marker_absent_means_unprovisioned_and_stale_values_are_ignored`, `req_prov_006_stored_values_with_marker_are_locked`, `req_prov_006_marker_with_missing_or_invalid_values_is_faulted`; H: HAT-4 |
| REQ-PROV-007 | The Wi-Fi mode is `wpa3` (default) or `wpa2`, chosen at first use; a raw 64-digit key is accepted only in `wpa2`; WPA2 must be selected explicitly. | `WifiMode`, `validate_passphrase_for_mode`, `Provisioning::prepare_commit` | T: `req_prov_007_default_mode_is_wpa3`, `req_prov_007_wpa2_must_be_chosen_explicitly`, `req_prov_007_wpa3_rejects_a_hex_key_at_commit_but_wpa2_accepts_it`, `req_prov_007_mode_parsing_is_case_insensitive_and_trimmed`, `req_prov_007_mode_default_and_spelling`, `req_prov_007_wpa3_rejects_a_raw_hex_key`, `req_prov_007_both_modes_accept_a_normal_password`; H: HAT-10 |
| REQ-PROV-008 | Commit requires SSID, passphrase and URL; validates all fields together; persists (marker last); only then locks. A persist failure leaves the device unprovisioned and retryable; an invalid commit never persists. | `Provisioning::commit`; `firmware::save_config`, `bind_commit_write` | T: `req_prov_008_commit_requires_all_fields`, `req_prov_008_commit_persists_before_locking`, `req_prov_008_persist_failure_leaves_device_unprovisioned_and_retryable`, `req_prov_008_invalid_commit_never_calls_persist`, `req_prov_008_commit_command_is_exact`; H: HAT-4, HAT-11 |
| REQ-PROV-009 | After commit, or when faulted, every write and every further commit is rejected and the configuration cannot change until a factory reset; a reboot stays locked. | `Provisioning::ensure_writable` | T: `req_prov_009_locked_device_rejects_all_writes_and_keeps_its_configuration`, `req_prov_009_locked_device_rejects_a_second_commit`, `req_prov_009_faulted_device_rejects_writes_and_commit`, `req_prov_009_a_reload_from_storage_stays_locked`; H: HAT-11 |

## Security

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-SEC-001 | Passphrases never appear in logs; telemetry URLs are logged as scheme and host only. | manual `Debug` for `DeviceConfig` and `Provisioning`; `telemetry::redact_url` | T: `req_sec_001_debug_output_redacts_secrets`, `req_sec_001_redact_url_keeps_only_scheme_and_host`; I |
| REQ-SEC-002 | The station joins only at the committed security level (WPA3 threshold for `wpa3`, WPA2 threshold for `wpa2`), never an open network and never without a valid passphrase, unless built with `insecure-lab`. | `status::select_security`; `firmware::start_wifi` | T: `req_sec_002_security_selection_follows_the_mode`, `req_sec_002_open_networks_only_in_lab_builds`; I; H: HAT-10 |
| REQ-SEC-003 | An `https://` telemetry POST is not attempted until SNTP has synchronised the clock. | `telemetry::should_post_telemetry`; `EspSntp` in `firmware::run` | T: `req_sec_003_posting_policy`; H: HAT-6 |
| REQ-SEC-004 | All GATT characteristics require an encrypted and authenticated link (LE Secure Connections, MITM, bonding, random per-boot passkey). | `firmware::configure_ble_security`, `secure_*` property helpers, `sdkconfig.defaults` | C: contract check of `*_ENC`/`*_AUTHEN`; I; H: HAT-1, HAT-2 |
| REQ-SEC-005 | Telemetry uses HTTPS with server certificate validation against the ESP-IDF certificate bundle, a 10 s timeout, and treats only 2xx as success. | `firmware::post_telemetry`; `sdkconfig.defaults`; contract `transport` block | C: contract check; I; H: HAT-5 |
| REQ-SEC-006 | No Wi-Fi credentials or site configuration are compiled into the firmware or published in CI artifacts. | `firmware.rs` has no build-time configuration | C: hygiene check; H: HAT-8 |
| REQ-SEC-007 | No remotely supplied value can terminate the main loop or prevent boot. | error handling in `firmware::run`; REQ-PROV-004/006 | I; H: HAT-3 |
| REQ-SEC-008 | A factory reset needs a deliberate physical action: the BOOT button held for 10 s while the firmware runs; a stalled loop cannot turn a tap into a hold; the reset erases NVS (configuration and BLE bonds) and waits for release before restarting. | `reset::HoldTimer`; `firmware::factory_reset` | T: `req_sec_008_hold_fires_exactly_once_when_the_threshold_is_reached`, `req_sec_008_release_resets_progress_and_rearms`, `req_sec_008_a_stalled_loop_cannot_turn_a_tap_into_a_hold`, `req_sec_008_the_contract_threshold_is_a_deliberate_long_press`; I; H: HAT-12 |
| REQ-SEC-009 | BLE advertising runs only while the device is unprovisioned; configuration characteristics are write-only. | `firmware::start_ble_provisioning`, `stop_ble_advertising` | C: contract check (write-only properties); H: HAT-11 |

## Cryptographic alignment (CNSA)

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-CRY-001 | Telemetry TLS is limited to TLS 1.2 and 1.3 with ChaCha20-Poly1305, DTLS and renegotiation disabled where the symbols exist; the collector policy (AES-256-GCM, SHA-384, P-384, no CBC/DHE/AES-128) is recorded in the telemetry contract; the CI sdkconfig check fails on any forbidden setting that is enabled. | `sdkconfig.defaults`; `contracts/http-telemetry-contract.json`; `build.yml` | C: contract and sdkconfig checks; H: HAT-5 |
| REQ-CRY-002 | Release artifacts are published with SHA-384 checksums. | `build.yml` | C: `validate_contracts.py`; H: HAT-8 |
| REQ-CRY-003 | The CNSA 1.0/2.0 alignment, algorithm inventory and gap register are kept in step with the code; cryptographic changes are reviewed against it. | [CNSA-ALIGNMENT.md](CNSA-ALIGNMENT.md); pull request template | C: documentation check; I |

## Telemetry, status and contracts

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-TEL-001 | The payload is `{"device":<id>,"tick":<u32>}` and the device identifier cannot break out of the JSON string. | `telemetry::build_telemetry_payload` | T: `req_tel_001_payload_matches_contract`, `req_tel_001_payload_sanitises_device_identifier` |
| REQ-TEL-002 | Only HTTP 2xx counts as delivered. | `telemetry::is_success_status` | T: `req_tel_002_only_2xx_is_success` |
| REQ-STA-001 | The status characteristic only ever carries the values listed in the BLE contract, including `unprovisioned` and `fault`. | `status::format_wifi_status`, `format_device_status` | T: `req_sta_001_wifi_status_strings_match_contract`, `req_sta_001_device_status_reports_the_provisioning_state` |
| REQ-CON-001 | Rust constants and the JSON contracts agree; provisioning is declared write-once. | `src/contract.rs`, `contracts/*.json` | T: `req_con_001_ble_contract_lists_every_identifier`, `req_con_001_contract_versions_match`, `req_con_001_limits_match`, `req_con_001_provisioning_is_declared_write_once`, `req_con_001_telemetry_contract_names_the_device`; C: `validate_contracts.py` |

## Build and process

| ID | Requirement | Implementation | Verification |
|----|-------------|----------------|--------------|
| REQ-BLD-001 | Builds are reproducible: pinned stable Rust, pinned ESP-IDF, pinned tools and runner image, `--locked` dependencies, checksums and a build record (toolchain, ESP-IDF, features) for every artifact. | `rust-toolchain.toml`, `.cargo/config.toml`, `build.yml` | C: `validate_contracts.py` |
| REQ-BLD-002 | Unit tests live under `tests/`, not in production sources; every `unsafe` block carries a `SAFETY:` comment; `insecure-lab` is never enabled for the release build. | repository layout | C: `validate_contracts.py` hygiene check |
| REQ-BLD-003 | The dependency set resolves to one `esp-idf-sys`, `esp-idf-hal` and `esp-idf-svc`; the versions used are documented with the reason for any newer release not being used; the stable-toolchain exception (`RUSTC_BOOTSTRAP`) is confined to the firmware build step. | `Cargo.toml`, `Cargo.lock`, `docs/BUILD-AND-TEST.md`, `build.yml` | C: `validate_contracts.py` |
| REQ-BLD-004 | The generated `sdkconfig` contains the security-relevant settings (Secure Connections only, certificate bundle, newlib) and none of the forbidden ones; the build fails otherwise. | `sdkconfig.defaults`, `build.yml` | C: CI step; H: HAT-2, HAT-9 |
| REQ-OPS-001 | Provisioning, factory reset and incident steps are documented. | [OPERATIONS.md](OPERATIONS.md) | I |
