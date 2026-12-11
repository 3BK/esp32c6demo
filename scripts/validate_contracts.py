#!/usr/bin/env python3
"""Validate contracts and keep code, contracts, lockfile, workflow and docs consistent.

Standard library only (Python 3.11+ for tomllib). Run from anywhere:

    python3 scripts/validate_contracts.py

Exit status is 0 when every check passes, 1 otherwise. Run in CI by the
"contracts" job of .github/workflows/build.yml.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors: list[str] = []

REQUIRED_DOCS = (
    "README.md", "CHANGELOG.md", "SECURITY.md",
    "docs/ARCHITECTURE.md", "docs/BUILD-AND-TEST.md", "docs/OPERATIONS.md",
    "docs/REQUIREMENTS-TRACEABILITY.md", "docs/REVIEW-FINDINGS.md",
    "docs/SECURITY-AND-COMPLIANCE.md", "docs/CNSA-ALIGNMENT.md", "docs/STPA-ANALYSIS.md",
    "docs/BLE-LAYER.md", "docs/ENTERPRISE-WIFI.md",
)
# Files that may contain `unsafe` (each block still needs a SAFETY: comment).
UNSAFE_ALLOWED = ("src/platform.rs", "src/ble_idf.rs")
CONFIG_CHARACTERISTICS = (
    "wifi_ssid", "wifi_password", "wifi_mode", "telemetry_url", "provisioning_commit",
    "wifi_identity", "enterprise_chain", "enterprise_key", "enterprise_key_passphrase",
)
ENTERPRISE_FIELDS = ["wifi_ssid", "wifi_identity", "enterprise_chain", "enterprise_key",
                     "enterprise_key_passphrase", "telemetry_url"]
MARKDOWN_LINK = re.compile(r"\]\(\s*https?://")


def check(condition: bool, message: str) -> None:
    if not condition:
        errors.append(message)


def read(path: str) -> str:
    try:
        return (ROOT / path).read_text(encoding="utf-8")
    except OSError as exc:
        errors.append(f"{path}: cannot read file: {exc}")
        return ""


def load_json(path: str) -> dict:
    try:
        return json.loads(read(path))
    except json.JSONDecodeError as exc:
        errors.append(f"{path}: cannot parse JSON: {exc}")
        return {}


def walk_strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield key
            yield from walk_strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk_strings(item)


def rust_constants(path: str) -> tuple[dict[str, str], dict[str, int]]:
    text = read(path)
    strings = dict(re.findall(r'pub const (\w+): &str = "([^"]*)";', text))
    numbers: dict[str, int] = {}
    for name, expr in re.findall(r"pub const (\w+): (?:usize|u32|u64|u8) = ([^;]+);", text):
        expr = expr.strip()
        if re.fullmatch(r"\d[\d_]*", expr):
            numbers[name] = int(expr.replace("_", ""))
        else:  # e.g. MAX_SSID_BYTES + 1, or a plain alias such as MAX_ENT_KEY_BYTES
            match = re.fullmatch(r"(\w+)\s*\+\s*(\d+)", expr)
            alias = re.fullmatch(r"[A-Z][A-Z0-9_]+", expr)
            if match and match.group(1) in numbers:
                numbers[name] = numbers[match.group(1)] + int(match.group(2))
            elif alias and expr in numbers:
                numbers[name] = numbers[expr]
    return strings, numbers


def check_ble(ble: dict, consts: dict[str, str], nums: dict[str, int]) -> None:
    check(ble.get("contractVersion") == consts.get("BLE_CONTRACT_VERSION"),
          "BLE contractVersion differs from BLE_CONTRACT_VERSION")
    check(ble.get("targetDevice") == consts.get("DEVICE_ID"), "BLE targetDevice != DEVICE_ID")
    check(ble.get("advertisedName") == consts.get("ADVERTISED_NAME"), "advertisedName mismatch")
    check(ble.get("serviceUuid") == consts.get("PROV_SERVICE_UUID"), "serviceUuid mismatch")

    nvs = ble.get("nvsPersistence", {})
    check(nvs.get("namespace") == consts.get("NVS_NAMESPACE"), "NVS namespace mismatch")
    check(nvs.get("keys") == {
        "ssid": consts.get("KEY_WIFI_SSID"),
        "password": consts.get("KEY_WIFI_PASS"),
        "mode": consts.get("KEY_WIFI_MODE"),
        "telemetryUrl": consts.get("KEY_TELEMETRY_URL"),
        "identity": consts.get("KEY_WIFI_IDENTITY"),
        "chain": consts.get("KEY_ENT_CHAIN"),
        "key": consts.get("KEY_ENT_KEY"),
        "keyPassphrase": consts.get("KEY_ENT_KEY_PASS"),
        "provisioned": consts.get("KEY_PROV_DONE"),
    }, "NVS keys mismatch")
    check(all(len(str(v)) <= 15 for v in nvs.get("keys", {}).values()),
          "NVS keys are limited to 15 characters")

    expected_uuids = {
        "wifi_ssid": consts.get("SSID_CHAR_UUID"),
        "wifi_password": consts.get("PASS_CHAR_UUID"),
        "wifi_mode": consts.get("MODE_CHAR_UUID"),
        "telemetry_url": consts.get("URL_CHAR_UUID"),
        "provisioning_commit": consts.get("COMMIT_CHAR_UUID"),
        "wifi_status": consts.get("STATUS_CHAR_UUID"),
        "wifi_identity": consts.get("IDENTITY_CHAR_UUID"),
        "enterprise_chain": consts.get("CHAIN_CHAR_UUID"),
        "enterprise_key": consts.get("KEY_CHAR_UUID"),
        "enterprise_key_passphrase": consts.get("KEY_PASS_CHAR_UUID"),
    }
    by_name = {c.get("name"): c for c in ble.get("characteristics", [])}
    check(set(by_name) == set(expected_uuids), "characteristic names differ from the expected set")
    for name, uuid in expected_uuids.items():
        check(by_name.get(name, {}).get("uuid") == uuid, f"{name}: UUID differs from contract.rs")

    # REQ-SEC-004: every characteristic requires an encrypted AND authenticated link.
    # REQ-PROV-009: configuration characteristics are write-only (nothing written is readable).
    for name in CONFIG_CHARACTERISTICS:
        props = set(by_name.get(name, {}).get("properties", []))
        check(props == {"WRITE", "WRITE_ENC", "WRITE_AUTHEN"},
              f"{name}: must be exactly WRITE + WRITE_ENC + WRITE_AUTHEN, found {sorted(props)}")
    status = by_name.get("wifi_status", {})
    check(set(status.get("properties", [])) == {"READ", "READ_ENC", "READ_AUTHEN", "NOTIFY"},
          "wifi_status must be READ + READ_ENC + READ_AUTHEN + NOTIFY")
    check(status.get("allowedValues") ==
          ["unprovisioned:ready", "unprovisioned:missing:<fields>", "unprovisioned:invalid:<reason>", "fault",
           "disconnected", "connecting:<ssid>", "connected:<ipv4>", "connected"],
          "wifi_status allowedValues changed (update format_status, docs and tests)")

    mode = by_name.get("wifi_mode", {})
    check(mode.get("allowedValues") == [consts.get("MODE_WPA3"), consts.get("MODE_WPA2"),
                                        consts.get("MODE_WPA3_ENTERPRISE"), consts.get("MODE_WPA2_ENTERPRISE")],
          "wifi_mode allowedValues must be [wpa3, wpa2, wpa3-enterprise, wpa2-enterprise] in that order (WPA3 first)")
    check(mode.get("default") == consts.get("MODE_WPA3"), "wifi_mode default must be wpa3")
    check(by_name.get("provisioning_commit", {}).get("commandValue") == consts.get("COMMIT_COMMAND"),
          "commit commandValue != COMMIT_COMMAND")

    prov = ble.get("provisioning", {})
    check(prov.get("writeOnce") is True, "provisioning.writeOnce must be true (REQ-PROV-009)")
    check(prov.get("defaultWifiMode") == consts.get("MODE_WPA3"), "provisioning.defaultWifiMode must be wpa3")
    check(prov.get("commitCharacteristic") == "provisioning_commit", "provisioning.commitCharacteristic mismatch")
    personal_fields = ["wifi_ssid", "wifi_password", "telemetry_url"]
    check(prov.get("requiredFields") == {
        consts.get("MODE_WPA3"): personal_fields, consts.get("MODE_WPA2"): personal_fields,
        consts.get("MODE_WPA3_ENTERPRISE"): ENTERPRISE_FIELDS, consts.get("MODE_WPA2_ENTERPRISE"): ENTERPRISE_FIELDS},
          "provisioning.requiredFields must list the fields of every mode")
    check("credentialConsistency" in prov, "provisioning.credentialConsistency must describe the mix rule (REQ-PROV-013)")
    check(prov.get("states") == ["unprovisioned", "locked", "fault"], "provisioning.states changed")
    check("factory reset" in str(prov.get("changeRequires", "")).lower(),
          "provisioning.changeRequires must name a physical factory reset")

    limits = ble.get("limits", {})
    for key, const in {
        "ssidMaxBytes": "MAX_SSID_BYTES",
        "passphraseMinBytes": "MIN_PASSPHRASE_BYTES",
        "passphraseMaxBytes": "MAX_PASSPHRASE_BYTES",
        "passphraseHexBytes": "PSK_HEX_BYTES",
        "telemetryUrlMaxBytes": "MAX_URL_BYTES",
        "writeMaxBytes": "MAX_WRITE_BYTES",
        "identityMaxBytes": "MAX_IDENTITY_BYTES",
        "enterpriseChainMaxBytes": "MAX_ENT_CHAIN_BYTES",
        "enterpriseKeyMaxBytes": "MAX_ENT_KEY_BYTES",
        "enterpriseMaxCertificates": "MAX_ENT_CERTIFICATES",
        "enterpriseMinCertificates": "MIN_ENT_CERTIFICATES",
        "keyPassphraseMinBytes": "MIN_KEY_PASSPHRASE_BYTES",
        "keyPassphraseMaxBytes": "MAX_KEY_PASSPHRASE_BYTES",
        "pbkdf2MinIterations": "MIN_PBKDF2_ITERATIONS",
        "factoryResetHoldMs": "RESET_HOLD_MS",
    }.items():
        check(limits.get(key) == nums.get(const), f"limit {key} != {const}")
    check(nums.get("NVS_URL_BUF_BYTES") == nums.get("MAX_URL_BYTES", 0) + 1,
          "NVS URL buffer must be MAX_URL_BYTES + 1 (value + NUL)")
    check(nums.get("NVS_SSID_BUF_BYTES") == nums.get("MAX_SSID_BYTES", 0) + 1,
          "NVS SSID buffer must be MAX_SSID_BYTES + 1 (value + NUL)")
    check(nums.get("NVS_PASS_BUF_BYTES") == nums.get("PSK_HEX_BYTES", 0) + 1,
          "NVS passphrase buffer must be PSK_HEX_BYTES + 1 (value + NUL)")
    check(nums.get("RESET_HOLD_MS", 0) >= 5000,
          "factory-reset hold must be at least 5 s to avoid accidental resets")
    check(nums.get("NVS_MODE_BUF_BYTES", 0) > len("wpa3-enterprise"),
          "NVS mode buffer must hold the longest mode name plus the NUL")
    check(nums.get("MAX_WRITE_BYTES", 0) <= 512, "MAX_WRITE_BYTES above 512 cannot be written to one attribute")
    check(nums.get("MAX_ENT_KEY_BYTES", 10**9) <= 4096,
          "ESP-IDF limits the private key to 4096 bytes (esp_eap_client_set_certificate_and_key)")
    check(nums.get("MAX_ENT_CHAIN_BYTES", 0) >= nums.get("MAX_WRITE_BYTES", 1),
          "the chain limit must allow at least one full write")
    check(nums.get("MIN_ENT_CERTIFICATES", 0) >= 2,
          "an enterprise chain needs the leaf plus an issuer that serves as trust anchor")
    check(nums.get("NVS_CHAIN_BUF_BYTES") == nums.get("MAX_ENT_CHAIN_BYTES")
          and nums.get("NVS_KEY_BUF_BYTES") == nums.get("MAX_ENT_KEY_BYTES"),
          "NVS blob buffers must equal the chain and key limits")

    # Pairing policy (REQ-SEC-010, REQ-SEC-012).
    security = ble.get("security", {})
    check(security.get("bonding") is False, "security.bonding must be false (REQ-SEC-012)")
    check(security.get("maxConnections") == nums.get("MAX_BLE_CONNECTIONS"),
          "security.maxConnections != MAX_BLE_CONNECTIONS")
    lockout = security.get("pairingLockout", {})
    for key, const in (("maxFailures", "MAX_PAIRING_FAILURES"), ("baseMs", "PAIRING_LOCKOUT_BASE_MS"),
                       ("maxMs", "PAIRING_LOCKOUT_MAX_MS")):
        check(lockout.get(key) == nums.get(const), f"pairingLockout.{key} != {const}")
    check(1 <= nums.get("MAX_PAIRING_FAILURES", 0) <= 10, "MAX_PAIRING_FAILURES must be between 1 and 10")
    check(nums.get("PAIRING_LOCKOUT_MAX_MS", 0) >= nums.get("PAIRING_LOCKOUT_BASE_MS", 1),
          "PAIRING_LOCKOUT_MAX_MS must not be below the base lock-out")
    check(prov.get("stagedValuesClearedOnConnectionChange") is True,
          "provisioning.stagedValuesClearedOnConnectionChange must be true (REQ-PROV-010)")

    # ATT error codes (REQ-GATT-002): contract JSON versus Rust constants, application range check.
    att_names = {
        "writeNotPermitted": "ATT_WRITE_NOT_PERMITTED", "insufficientAuthentication": "ATT_INSUFFICIENT_AUTHENTICATION",
        "invalidValueLength": "ATT_INVALID_VALUE_LENGTH", "unlikelyError": "ATT_UNLIKELY_ERROR",
        "insufficientEncryption": "ATT_INSUFFICIENT_ENCRYPTION", "notUtf8": "ATT_APP_NOT_UTF8",
        "ssidTooLong": "ATT_APP_SSID_TOO_LONG", "controlCharacter": "ATT_APP_CONTROL_CHARACTER",
        "passphraseLength": "ATT_APP_PASSPHRASE_LENGTH", "passphraseCharacters": "ATT_APP_PASSPHRASE_CHARACTERS",
        "wpa3Passphrase": "ATT_APP_WPA3_PASSPHRASE", "modeInvalid": "ATT_APP_MODE_INVALID",
        "urlTooLong": "ATT_APP_URL_TOO_LONG", "urlInvalidCharacter": "ATT_APP_URL_INVALID_CHARACTER",
        "urlScheme": "ATT_APP_URL_SCHEME", "urlCredentials": "ATT_APP_URL_CREDENTIALS",
        "urlAuthority": "ATT_APP_URL_AUTHORITY", "incomplete": "ATT_APP_INCOMPLETE",
        "badCommand": "ATT_APP_BAD_COMMAND", "persistFailed": "ATT_APP_PERSIST_FAILED",
        "identityInvalid": "ATT_APP_IDENTITY_INVALID", "pemFormat": "ATT_APP_PEM_FORMAT",
        "chainTooLarge": "ATT_APP_CHAIN_TOO_LARGE", "keyTooLarge": "ATT_APP_KEY_TOO_LARGE",
        "chainTooShort": "ATT_APP_CHAIN_TOO_SHORT", "chainInvalid": "ATT_APP_CHAIN_INVALID",
        "chainOrder": "ATT_APP_CHAIN_ORDER", "certNotP384": "ATT_APP_CERT_NOT_P384",
        "certSignature": "ATT_APP_CERT_SIGNATURE", "keyInvalid": "ATT_APP_KEY_INVALID",
        "keyProtection": "ATT_APP_KEY_PROTECTION", "keyPassphrase": "ATT_APP_KEY_PASSPHRASE",
        "credentialMix": "ATT_APP_CREDENTIAL_MIX",
    }
    att = ble.get("attErrors", {})
    check(set(att) == set(att_names), "attErrors keys differ from the expected set")
    for key, const in att_names.items():
        check(att.get(key) == nums.get(const), f"attErrors.{key} != {const}")
    app_codes = [v for k, v in att.items() if k not in (
        "writeNotPermitted", "insufficientAuthentication", "invalidValueLength", "unlikelyError",
        "insufficientEncryption")]
    check(all(128 <= c <= 159 for c in app_codes if isinstance(c, int)),
          "application ATT error codes must be in 128..=159")
    check(len(set(att.values())) == len(att), "attErrors values must be distinct")

    # Enterprise credentials (REQ-ENT-001, REQ-ENT-002): algorithm policy must be declared and strict.
    enterprise = ble.get("enterprise", {})
    check(enterprise.get("eapMethod") == "EAP-TLS", "enterprise.eapMethod must be EAP-TLS")
    check(set(enterprise.get("modes", {})) == {consts.get("MODE_WPA2_ENTERPRISE"), consts.get("MODE_WPA3_ENTERPRISE")},
          "enterprise.modes must describe exactly the two enterprise modes")
    chain = enterprise.get("chain", {})
    check("secp384r1" in str(chain.get("publicKey", "")), "enterprise.chain.publicKey must name secp384r1 (P-384)")
    check(chain.get("signature") == "ecdsa-with-SHA384", "enterprise.chain.signature must be ecdsa-with-SHA384")
    check(chain.get("minCertificates") == nums.get("MIN_ENT_CERTIFICATES")
          and chain.get("maxCertificates") == nums.get("MAX_ENT_CERTIFICATES")
          and chain.get("maxBytes") == nums.get("MAX_ENT_CHAIN_BYTES"),
          "enterprise.chain limits differ from contract.rs")
    key = enterprise.get("key", {})
    protection = str(key.get("protection", ""))
    check("AES-256-CBC" in protection and "PBKDF2" in protection and "HMAC-SHA-384" in protection,
          "enterprise.key.protection must require PBKDF2 with HMAC-SHA-384 and AES-256-CBC")
    check(key.get("maxBytes") == nums.get("MAX_ENT_KEY_BYTES"), "enterprise.key.maxBytes != MAX_ENT_KEY_BYTES")
    check("ENCRYPTED PRIVATE KEY" in str(key.get("format", "")), "enterprise.key.format must name ENCRYPTED PRIVATE KEY")
    check(enterprise.get("identity", {}).get("maxBytes") == nums.get("MAX_IDENTITY_BYTES"),
          "enterprise.identity.maxBytes != MAX_IDENTITY_BYTES")
    passphrase = enterprise.get("keyPassphrase", {})
    check(passphrase.get("minBytes") == nums.get("MIN_KEY_PASSPHRASE_BYTES")
          and passphrase.get("maxBytes") == nums.get("MAX_KEY_PASSPHRASE_BYTES"),
          "enterprise.keyPassphrase limits differ from contract.rs")
    check("notVerifiedOnTheDevice" in enterprise, "enterprise.notVerifiedOnTheDevice must state what the device cannot check")
    check("serverCertificateValidity" in enterprise, "enterprise.serverCertificateValidity must state that it is not enforced")

    # Local indicator (REQ-HMI-001, REQ-HMI-002).
    indicator = ble.get("indicator", {})
    check(indicator.get("gpio") == nums.get("INDICATOR_GPIO"), "indicator.gpio != INDICATOR_GPIO")
    check(nums.get("INDICATOR_GPIO") not in (4, 5, 6, 7, 8, 9, 12, 13, 15) and
          not 24 <= nums.get("INDICATOR_GPIO", 0) <= 30,
          "INDICATOR_GPIO is a strapping, JTAG, USB or flash pin (REQ-HMI-002)")
    for key, const in (("unprovisionedHalfPeriodMs", "INDICATOR_UNPROVISIONED_MS"),
                       ("lockedHalfPeriodMs", "INDICATOR_LOCKED_MS"), ("faultHalfPeriodMs", "INDICATOR_FAULT_MS")):
        check(indicator.get(key) == nums.get(const), f"indicator.{key} != {const}")
    check(nums.get("HMI_PERIOD_MS", 10**9) <= nums.get("RESET_HOLD_STEP_MAX_MS", 0),
          "HMI_PERIOD_MS must not exceed RESET_HOLD_STEP_MAX_MS (REQ-SEC-014)")


def check_telemetry(telem: dict, consts: dict[str, str]) -> None:
    check(telem.get("$schema") == "https://json-schema.org/draft/2020-12/schema",
          "$schema must be the plain JSON Schema 2020-12 URL")
    check(telem.get("contractVersion") == consts.get("TELEMETRY_CONTRACT_VERSION"),
          "telemetry contractVersion differs from TELEMETRY_CONTRACT_VERSION")
    transport = telem.get("transport", {})
    check(transport.get("method") == "POST", "transport.method must be POST")
    check(transport.get("scheme") == "https", "transport.scheme must be https (REQ-SEC-005)")
    check(transport.get("serverCertificateValidation") == "required",
          "server certificate validation must be required")
    check(transport.get("contentType") == "application/json", "contentType must be application/json")
    check(transport.get("requiresContentLength") is True, "requiresContentLength must be true")
    policy = telem.get("collectorTlsPolicy", {})
    check(set(policy.get("cipherSuites", [])) == {
        "TLS_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
        "collectorTlsPolicy.cipherSuites must be exactly the three AES-256-GCM / SHA-384 suites (REQ-CRY-001)")
    check(policy.get("keyExchangeGroups") == ["secp384r1"],
          "collectorTlsPolicy.keyExchangeGroups must be [secp384r1]")
    check({"CBC", "DHE", "AES-128"} <= set(policy.get("notAllowed", [])),
          "collectorTlsPolicy.notAllowed must list CBC, DHE and AES-128")
    check(telem.get("required") == ["device", "tick"], "required must be [device, tick]")
    check(telem.get("additionalProperties") is False, "additionalProperties must be false")
    props = telem.get("properties", {})
    check(props.get("device", {}).get("const") == consts.get("DEVICE_ID"), "device const != DEVICE_ID")
    tick = props.get("tick", {})
    check(tick.get("type") == "integer" and tick.get("minimum") == 0
          and tick.get("maximum") == 4294967295, "tick must be an integer in 0..=u32::MAX")


def check_firmware_uuids(consts: dict[str, str]) -> None:
    expected = {consts.get(k) for k in (
        "PROV_SERVICE_UUID", "SSID_CHAR_UUID", "PASS_CHAR_UUID", "URL_CHAR_UUID",
        "STATUS_CHAR_UUID", "MODE_CHAR_UUID", "COMMIT_CHAR_UUID", "IDENTITY_CHAR_UUID",
        "CHAIN_CHAR_UUID", "KEY_CHAR_UUID", "KEY_PASS_CHAR_UUID")}
    found = set(re.findall(r'uuid128!\("([0-9a-fA-F-]{36})"\)', read("src/ble_wrapper.rs")))
    check(found == expected,
          f"uuid128! literals in ble_wrapper.rs {sorted(found)} != contract {sorted(x for x in expected if x)}")
    # The raw adapter must not carry UUID literals: it takes them from the profile (single source).
    check(not re.search(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', read("src/ble_idf.rs")),
          "src/ble_idf.rs must take UUIDs from the profile, not contain literals")


def check_lock_and_manifest() -> None:
    manifest = tomllib.loads(read("Cargo.toml"))
    lock = tomllib.loads(read("Cargo.lock"))
    name = manifest["package"]["name"]
    version = manifest["package"]["version"]
    entry = [p for p in lock.get("package", []) if p.get("name") == name]
    check(len(entry) == 1, f"Cargo.lock has no single entry for {name}")
    if entry:
        check(entry[0].get("version") == version,
              f"Cargo.lock root version {entry[0].get('version')} != Cargo.toml {version} "
              "(`cargo build --locked` would fail)")
    for package in lock.get("package", []):
        if "source" in package:
            check(bool(re.fullmatch(r"[0-9a-f]{64}", package.get("checksum", ""))),
                  f"Cargo.lock: {package['name']} {package['version']} lacks a SHA-256 checksum")

    # esp-idf-sys has a `links` key: two versions in one graph cannot be built. The usual
    # cause is a crate (for example esp32-nimble) pinned to an older esp-idf-svc line.
    for crate in ("esp-idf-sys", "esp-idf-hal", "esp-idf-svc"):
        versions = sorted(p["version"] for p in lock.get("package", []) if p.get("name") == crate)
        check(len(versions) == 1, f"Cargo.lock must contain exactly one {crate}, found {versions}")

    # The build script is compiled for the HOST, where esp-idf-sys is not in the dependency graph
    # and therefore does not switch on embuild's `espidf` feature. Without it `cargo test` fails
    # with E0433 "cannot find `espidf` in `embuild`" (REQ-BLD-007).
    embuild = manifest.get("build-dependencies", {}).get("embuild")
    check(isinstance(embuild, dict) and "espidf" in embuild.get("features", []),
          "Cargo.toml: [build-dependencies] embuild must enable the `espidf` feature "
          "(a host build fails with E0433 otherwise)")
    check("embuild::espidf" in read("build.rs"), "build.rs: expected the embuild::espidf call that needs the feature")

    changelog = read("CHANGELOG.md")
    check(f"## [{version}]" in changelog, f"CHANGELOG.md has no entry for {version}")

    toolchain_cfg = tomllib.loads(read("rust-toolchain.toml"))["toolchain"]
    toolchain = toolchain_cfg["channel"]
    workflow = read(".github/workflows/build.yml")
    check(re.search(rf'^\s*RUST_TOOLCHAIN:\s*"?{re.escape(toolchain)}"?\s*$', workflow, re.M) is not None,
          "RUST_TOOLCHAIN in build.yml differs from rust-toolchain.toml")
    check(bool(re.fullmatch(r"\d+\.\d+\.\d+", toolchain)),
          f"rust-toolchain.toml should pin an exact stable release, found '{toolchain}'")
    check("rust-src" in toolchain_cfg.get("components", []),
          "rust-toolchain.toml must include rust-src (build-std)")

    config = tomllib.loads(read(".cargo/config.toml"))
    esp_target = config.get("target", {}).get("riscv32imac-esp-espidf", {})
    check(esp_target.get("linker") == "ldproxy", ".cargo/config.toml: linker for the ESP target must be ldproxy")
    check("unstable" not in config and "target" not in config.get("build", {}),
          ".cargo/config.toml must not set [build] target or [unstable] (host tests must work unchanged)")
    fw = config.get("alias", {}).get("fw", "")
    check("-Zbuild-std=std,panic_abort" in fw and "riscv32imac-esp-espidf" in fw and "--release" in fw,
          ".cargo/config.toml: alias `fw` must be a release build-std build for the ESP target")
    idf = config.get("env", {}).get("ESP_IDF_VERSION")
    check(isinstance(idf, str) and re.fullmatch(r"v\d+\.\d+(\.\d+)?", idf or "") is not None,
          ".cargo/config.toml: ESP_IDF_VERSION must be a pinned vX.Y[.Z] tag")
    check(config.get("env", {}).get("MCU") == "esp32c6", ".cargo/config.toml: MCU must be esp32c6")

    # Version baselines must be written down where people look for them. Only the "Used"
    # column (second data column) of the version table counts, not "Latest found".
    build_doc = read("docs/BUILD-AND-TEST.md")

    def used_cell(label_prefix: str) -> str:
        for line in build_doc.splitlines():
            if not line.startswith("|"):
                continue
            cells = [c.strip().strip("`") for c in line.strip().strip("|").split("|")]
            if len(cells) >= 3 and cells[0].startswith(label_prefix):
                return cells[1]
        return ""

    check(toolchain in used_cell("Rust (stable)"),
          f"docs/BUILD-AND-TEST.md 'Used' column for Rust does not show the pinned toolchain {toolchain}")
    check(str(idf) in used_cell("ESP-IDF"),
          f"docs/BUILD-AND-TEST.md 'Used' column for ESP-IDF does not show ESP_IDF_VERSION {idf}")
    for crate in ("esp-idf-svc", "esp-idf-sys", "esp-idf-hal", "esp32-nimble"):
        v = [p["version"] for p in lock.get("package", []) if p.get("name") == crate]
        if v:
            check(v[0] in used_cell(crate),
                  f"docs/BUILD-AND-TEST.md 'Used' column for {crate} does not show the locked version {v[0]}")


def check_hygiene() -> None:
    sources = [*ROOT.glob("src/**/*.rs")]
    # REQ-BLD-008: Rust files at the repository root belong to no build and are almost always stale
    # copies (0.5.0 shipped five of them next to tests/). Only build.rs is allowed there.
    stray = sorted(path.name for path in ROOT.glob("*.rs") if path.name != "build.rs")
    check(not stray, f"stray Rust files at the repository root (delete them; tests live in tests/): {stray}")
    # Private keys must never be committed, not even throw-away ones in tests: the tests assemble
    # the armour at run time so no source line matches a secret scanner.
    key_armour = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    for path in [*ROOT.glob("src/**/*.rs"), *ROOT.glob("tests/**/*.rs"), *ROOT.glob("scripts/*.py"),
                 *ROOT.glob("contracts/*.json"), *ROOT.glob(".github/**/*.yml")]:
        check(key_armour.search(path.read_text(encoding="utf-8")) is None,
              f"{path.relative_to(ROOT)}: contains private-key PEM armour (assemble it at run time instead)")
    # Markdown-link artefacts pasted from rendered text (found in 0.1.0 sources).
    for path in [*sources, *ROOT.glob("tests/**/*.rs"), *ROOT.glob("contracts/*.json"),
                 *ROOT.glob(".github/**/*.yml"), *ROOT.glob("scripts/*.py")]:
        # The regression test in tests/ deliberately contains one such string.
        if path.name == "provisioning_validation.rs":
            continue
        check(not MARKDOWN_LINK.search(path.read_text(encoding="utf-8")),
              f"{path.relative_to(ROOT)}: markdown link syntax inside a source/contract file")
    # No cleartext URLs or private/loopback IP literals in production code; no inline tests.
    private_ip = re.compile(
        r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|127\.\d+\.\d+\.\d+)\b")
    for path in sources:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(ROOT)
        check("http://" not in text, f"{rel}: cleartext http:// literal in production code")
        check(not private_ip.search(text), f"{rel}: hard-coded IP address in production code")
        check("#[cfg(test)]" not in text, f"{rel}: unit tests belong in tests/, not src/")
        # Every unsafe block needs a SAFETY comment right above it, and only the files in
        # UNSAFE_ALLOWED may contain unsafe code at all (the library crate also has
        # #![forbid(unsafe_code)]).
        lines = text.splitlines()
        for number, line in enumerate(lines):
            if re.search(r"\bunsafe\s*\{", line) or re.search(r"\bunsafe impl\b", line):
                check(rel.as_posix() in UNSAFE_ALLOWED, f"{rel}:{number + 1}: unsafe outside {UNSAFE_ALLOWED}")
                # The comment block directly above the statement must contain SAFETY:.
                above, index = [], number - 1
                while index >= 0 and lines[index].lstrip().startswith("//"):
                    above.append(lines[index])
                    index -= 1
                check(any("SAFETY:" in text_line for text_line in above),
                      f"{rel}:{number + 1}: unsafe block without a SAFETY: comment directly above it")
        if rel.as_posix() in UNSAFE_ALLOWED:
            check("#![allow(unsafe_code)]" in text, f"{rel}: must declare #![allow(unsafe_code)]")
    check("#![forbid(unsafe_code)]" in read("src/lib.rs"), "src/lib.rs must keep #![forbid(unsafe_code)]")
    # No build-time credential injection.
    firmware = read("src/firmware.rs")
    for pattern in (r"\bWIFI_SSID\b", r"\bWIFI_PASS\b", r"\bTELEMETRY_URL\b", r"option_env!"):
        check(not re.search(pattern, firmware),
              f"src/firmware.rs: build-time configuration matching {pattern} is not allowed")
    # Write-once provisioning: no code path may reintroduce a post-commit write.
    check(not re.search(r"\bapply_update\b|\brevision\b", firmware),
          "src/firmware.rs: the old mutable-configuration API (apply_update/revision) must not return")
    # The release workflow must never enable the lab feature.
    workflow = read(".github/workflows/build.yml")
    builds = re.findall(r"^\s*(?:run:\s*)?cargo (?:build|fw)\b[^\n]*", workflow, re.M)
    check(any("cargo fw --locked" in b for b in builds), "workflow must build with `cargo fw --locked`")
    check(all("insecure-lab" not in b for b in builds), "release build command must not enable insecure-lab")
    # Reproducibility, least privilege and CNSA 1.0 hash for artifacts.
    runners = re.findall(r"^\s*runs-on:\s*(\S+)\s*$", workflow, re.M)
    check(bool(runners) and all(re.fullmatch(r"ubuntu-\d+\.\d+", r) for r in runners),
          f"workflow must pin runner images (for example ubuntu-24.04), found {runners}")
    check(workflow.count('RUSTC_BOOTSTRAP: "1"') == 1,
          "RUSTC_BOOTSTRAP must be set in exactly one place (the firmware build step)")
    check(re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", workflow, re.M) is not None,
          "workflow permissions must be contents: read only")
    check("dtolnay/rust-toolchain" not in workflow, "toolchain must be installed with rustup, not a third-party action")
    check("sha384sum" in workflow and "SHA384SUMS" in workflow,
          "workflow must publish SHA-384 checksums (REQ-CRY-002)")
    # BLE adapter matrix (REQ-BLD-005): the experimental adapter is built but never uploaded.
    matrix_features = re.findall(r'^\s+features:\s*"([^"]*)"\s*$', workflow, re.M)
    check(sorted(matrix_features) == ["", "--features ble-idf"],
          f"build matrix must have exactly the default and the ble-idf entries, found {matrix_features}")
    check(re.search(r"ble: esp32-nimble\s+features: \"\"\s+experimental: false", workflow) is not None,
          "matrix entry esp32-nimble must be experimental: false")
    check(re.search(r"ble: idf\s+features: \"--features ble-idf\"\s+experimental: true", workflow) is not None,
          "matrix entry idf must be experimental: true")
    check("continue-on-error: ${{ matrix.experimental }}" in workflow,
          "firmware job must use continue-on-error: ${{ matrix.experimental }}")
    check(workflow.count("if: ${{ !matrix.experimental }}") >= 2,
          "image creation and artifact upload must be skipped for the experimental adapter")
    check("esp32c6-freertos-demo-firmware-${{ github.sha }}" in workflow,
          "artifact must be named with the commit (REQ-BLD-006)")
    check("event:          ${{ github.event_name }}" in workflow, "BUILD-INFO must record the triggering event")
    # sdkconfig policy lines must stay in step with the CI check.
    sdk = read("sdkconfig.defaults")
    for line in ("CONFIG_BT_NIMBLE_SM_SC=y", "CONFIG_BT_NIMBLE_SM_LEGACY=n", "CONFIG_LIBC_NEWLIB=y",
                 "CONFIG_BT_NIMBLE_NVS_PERSIST=n", "CONFIG_BT_NIMBLE_MAX_CONNECTIONS=1",
                 "CONFIG_ESP_WIFI_ENABLE_WPA3_SAE=y", "CONFIG_MBEDTLS_SSL_PROTO_TLS1_2=y",
                 "CONFIG_MBEDTLS_CHACHA20_C=n"):
        check(re.search(rf"^{re.escape(line)}\s*$", sdk, re.M) is not None, f"sdkconfig.defaults lacks {line}")
    for symbol in ("BT_NIMBLE_SM_LEGACY", "BT_NIMBLE_NVS_PERSIST", "MBEDTLS_CHACHA20_C", "MBEDTLS_POLY1305_C",
                   "MBEDTLS_SSL_PROTO_DTLS", "MBEDTLS_SSL_RENEGOTIATION"):
        check(f"forbid {symbol}" in workflow, f"build.yml does not check forbidden setting {symbol}")
    for doc in REQUIRED_DOCS:
        check((ROOT / doc).is_file(), f"missing documentation file {doc}")


def check_enterprise(nums: dict[str, int]) -> None:
    """REQ-ENT-001/002: the off-device pre-flight script must apply the same rules as the firmware."""
    script = read("scripts/check_enterprise_credentials.py")
    limits = {
        "MAX_CERTS": "MAX_ENT_CERTIFICATES", "MIN_CERTS": "MIN_ENT_CERTIFICATES",
        "MAX_CHAIN_BYTES": "MAX_ENT_CHAIN_BYTES", "MAX_KEY_BYTES": "MAX_ENT_KEY_BYTES",
        "MAX_IDENTITY_BYTES": "MAX_IDENTITY_BYTES", "MIN_PASSPHRASE_BYTES": "MIN_KEY_PASSPHRASE_BYTES",
        "MAX_PASSPHRASE_BYTES": "MAX_KEY_PASSPHRASE_BYTES", "MIN_ITERATIONS": "MIN_PBKDF2_ITERATIONS",
        "MAX_WRITE_BYTES": "MAX_WRITE_BYTES",
    }
    for name, const in limits.items():
        match = re.search(rf"^{name} = (\d+)$", script, re.M)
        check(match is not None and int(match.group(1)) == nums.get(const),
              f"scripts/check_enterprise_credentials.py: {name} differs from {const} in src/contract.rs")
    der = read("src/der.rs")
    oids = re.findall(r"const (OID_\w+): &\[u8\] = &\[([^\]]+)\];", der)
    check(len(oids) >= 11, f"src/der.rs: expected at least 11 OID constants, found {len(oids)}")
    for name, body in oids:
        hexed = bytes(int(token, 16) for token in re.findall(r"0x[0-9a-fA-F]{2}", body)).hex()
        check(f'bytes.fromhex("{hexed}")' in script,
              f"scripts/check_enterprise_credentials.py does not contain the OID of {name} ({hexed})")
    doc = read("docs/ENTERPRISE-WIFI.md")
    for needle in ("EAP-TLS", "P-384", "PKCS#8", "check_enterprise_credentials.py", "WPA3-Enterprise 192-bit",
                   "factory reset", "R27", "R28", "R29", "chunk"):
        check(needle in doc, f"docs/ENTERPRISE-WIFI.md must mention '{needle}'")
    # The enterprise Wi-Fi calls are unsafe FFI: they must stay in platform.rs.
    firmware = read("src/firmware.rs")
    check("esp_eap_client" not in firmware and "esp_wifi_sta_enterprise" not in firmware,
          "src/firmware.rs must not call the supplicant directly; use platform::enterprise_*")
    sdk = read("sdkconfig.defaults")
    for line in ("CONFIG_ESP_WIFI_ENTERPRISE_SUPPORT=y", "CONFIG_ESP_WIFI_SUITE_B_192=y",
                 "CONFIG_ESP_WIFI_GCMP_SUPPORT=y", "CONFIG_ESP_TASK_WDT_TIMEOUT_S=20"):
        check(re.search(rf"^{re.escape(line)}\s*$", sdk, re.M) is not None, f"sdkconfig.defaults lacks {line}")


def check_links() -> None:
    """Relative Markdown links and heading anchors must resolve (a renamed heading breaks them silently)."""
    def slug(heading: str) -> str:
        heading = re.sub(r"[`*~]", "", heading.strip().lower())
        return re.sub(r"[^\w\- ]", "", heading).replace(" ", "-")

    files = [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), *ROOT.glob(".github/*.md")]
    anchors: dict[Path, set[str]] = {}
    for path in files:
        text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
        anchors[path.resolve()] = {slug(m.group(2)) for m in re.finditer(r"^(#{1,6})\s+(.+)$", text, re.M)}
    for path in files:
        raw = path.read_text(encoding="utf-8")
        check(raw.count("```") % 2 == 0, f"{path.relative_to(ROOT)}: unbalanced code fences")
        text = re.sub(r"```.*?```", "", raw, flags=re.S)
        for match in re.finditer(r"\[[^\]]*\]\(([^)\s]+)\)", text):
            target = match.group(1)
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            name, _, fragment = target.partition("#")
            resolved = (path.parent / name).resolve() if name else path.resolve()
            if not resolved.exists():
                check(False, f"{path.relative_to(ROOT)}: broken link {target}")
            elif fragment and resolved.suffix == ".md":
                check(fragment in anchors.get(resolved, set()), f"{path.relative_to(ROOT)}: broken anchor {target}")


def check_cnsa_doc() -> None:
    doc = read("docs/CNSA-ALIGNMENT.md")
    for needle in ("CNSA 1.0", "CNSA 2.0", "WPA3-Enterprise", "RFC 9151", "AES-256", "SHA-384", "P-384",
                   "XTS-AES-128", "Gap register", "not a certification"):
        check(needle in doc, f"docs/CNSA-ALIGNMENT.md must mention '{needle}'")
    gap_ids = set(re.findall(r"^\| (G\d+) \|", doc, re.M))
    check(len(gap_ids) >= 8, f"docs/CNSA-ALIGNMENT.md gap register lists only {len(gap_ids)} gaps")
    sec = read("docs/SECURITY-AND-COMPLIANCE.md")
    check("CNSA-ALIGNMENT.md" in sec, "docs/SECURITY-AND-COMPLIANCE.md must link to docs/CNSA-ALIGNMENT.md")


def check_traceability() -> None:
    doc = read("docs/REQUIREMENTS-TRACEABILITY.md")
    referenced = set(re.findall(r"`(req_[a-z0-9_]+)`", doc))
    defined: set[str] = set()
    for path in ROOT.glob("tests/*.rs"):
        defined |= set(re.findall(r"^fn (req_[a-z0-9_]+)\(", path.read_text(encoding="utf-8"), re.M))
    check(not (referenced - defined), f"traceability doc references unknown tests: {sorted(referenced - defined)}")
    check(not (defined - referenced), f"tests missing from traceability doc: {sorted(defined - referenced)}")
    # Every requirement ID used in tests or docs must be defined in the matrix.
    ids_defined = set(re.findall(r"^\| (REQ-[A-Z]+-\d+) \|", doc, re.M))
    source_text = "".join(path.read_text(encoding="utf-8") for path in sorted(ROOT.glob("src/*.rs")))
    ids_used = set(re.findall(r"REQ-[A-Z]+-\d+", source_text))
    check(not (ids_used - ids_defined),
          f"requirement IDs used in source but not defined in the matrix: {sorted(ids_used - ids_defined)}")


def check_cross_references() -> None:
    """Every HAT-n, R-n/Rn and REQ-... mentioned in a document must be defined where it belongs."""
    ops = read("docs/OPERATIONS.md")
    sec = read("docs/SECURITY-AND-COMPLIANCE.md")
    rtm = read("docs/REQUIREMENTS-TRACEABILITY.md")
    hats = set(re.findall(r"^\| (HAT-\d+) \|", ops, re.M))
    risks = set(re.findall(r"^\| (R\d+) \|", sec, re.M))
    reqs = set(re.findall(r"^\| (REQ-[A-Z]+-\d+) \|", rtm, re.M))
    check(len(hats) >= 19, f"OPERATIONS.md defines only {len(hats)} hardware acceptance tests")
    for path in ["README.md", "CHANGELOG.md", "SECURITY.md", *sorted(str(p.relative_to(ROOT)) for p in ROOT.glob("docs/*.md"))]:
        text = read(path)
        for hat in sorted(set(re.findall(r"\bHAT-\d+\b", text))):
            check(hat in hats, f"{path}: {hat} is not defined in docs/OPERATIONS.md")
        for risk in sorted(set(re.findall(r"\bR-?(\d{1,2})\b", text))):
            check(f"R{risk}" in risks, f"{path}: risk R{risk} is not defined in docs/SECURITY-AND-COMPLIANCE.md")
        if path.endswith("STPA-ANALYSIS.md") or path.endswith("BLE-LAYER.md"):
            for req in sorted(set(re.findall(r"\bREQ-[A-Z]+-\d+\b", text))):
                check(req in reqs, f"{path}: {req} is not defined in the requirements matrix")


def check_stpa() -> None:
    """REQ-STPA-001: the STPA tables must be complete and consistent."""
    doc = read("docs/STPA-ANALYSIS.md")
    losses = set(re.findall(r"^\| (L-\d+) \|", doc, re.M))
    hazard_rows = dict(re.findall(r"^\| (H-\d+) \|(.*)$", doc, re.M))
    constraint_rows = dict(re.findall(r"^\| (SC-\d+) \|(.*)$", doc, re.M))
    uca_rows = dict(re.findall(r"^\| (UCA-\d+\.\d+) \|(.*)$", doc, re.M))
    scenario_rows = dict(re.findall(r"^\| (LS-\d+) \|(.*)$", doc, re.M))
    check(len(losses) >= 7, f"STPA: expected at least 7 losses, found {len(losses)}")
    check(len(hazard_rows) >= 9, f"STPA: expected at least 9 hazards, found {len(hazard_rows)}")
    check(len(constraint_rows) >= len(hazard_rows), "STPA: fewer system-level constraints than hazards")
    check(len(uca_rows) >= 56, f"STPA: expected at least 56 unsafe control actions, found {len(uca_rows)}")
    check(len(scenario_rows) >= 15, f"STPA: expected at least 15 loss scenarios, found {len(scenario_rows)}")

    for hazard, row in hazard_rows.items():
        mentioned = set(re.findall(r"L-\d+", row))
        check(bool(mentioned) and mentioned <= losses, f"STPA: {hazard} must name existing losses, names {sorted(mentioned)}")
    covered_by_constraints: set[str] = set()
    for constraint, row in constraint_rows.items():
        mentioned = set(re.findall(r"H-\d+", row))
        check(bool(mentioned) and mentioned <= set(hazard_rows), f"STPA: {constraint} must name existing hazards")
        covered_by_constraints |= mentioned
    check(set(hazard_rows) <= covered_by_constraints,
          f"STPA: hazards without a constraint: {sorted(set(hazard_rows) - covered_by_constraints)}")

    addressed: set[str] = set()
    for uca, row in uca_rows.items():
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        check(len(cells) == 5, f"STPA: {uca} must have 6 columns (ID, CA, type, action, hazards, resolution)")
        if len(cells) != 5:
            continue
        _, kind, _, hazards, resolution = cells
        check(kind in ("NP", "P", "TW", "ST"), f"STPA: {uca} has unknown type '{kind}'")
        named = set(re.findall(r"H-\d+", hazards))
        check(bool(named) and named <= set(hazard_rows), f"STPA: {uca} must name existing hazards")
        addressed |= named
        check(re.search(r"REQ-[A-Z]+-\d+|\bR-?\d+\b|Accepted", resolution) is not None,
              f"STPA: {uca} has no resolution (a requirement, an accepted residual risk, or both)")
        check("Accepted" not in resolution or re.search(r"\bR-?\d+\b", resolution) is not None
              or "by design" in resolution,
              f"STPA: {uca} is accepted without a residual-risk ID")
    check(set(hazard_rows) <= addressed,
          f"STPA: hazards without any unsafe control action: {sorted(set(hazard_rows) - addressed)}")
    for scenario, row in scenario_rows.items():
        named = set(re.findall(r"UCA-\d+\.\d+", row))
        check(bool(named) and named <= set(uca_rows), f"STPA: {scenario} must name existing unsafe control actions")
    check("not been reviewed" in doc.lower() or "nobody yet" in doc.lower(),
          "STPA: the status section must state that the analysis has not been reviewed")


def main() -> int:
    ble = load_json("contracts/ble-provisioning-contract.json")
    telem = load_json("contracts/http-telemetry-contract.json")
    for label, data in (("ble", ble), ("telemetry", telem)):
        check(not any(MARKDOWN_LINK.search(s) or "[http" in s for s in walk_strings(data)),
              f"{label} contract contains markdown link artefacts")
    consts, nums = rust_constants("src/contract.rs")
    if ble:
        check_ble(ble, consts, nums)
    if telem:
        check_telemetry(telem, consts)
    check_firmware_uuids(consts)
    check_enterprise(nums)
    check_lock_and_manifest()
    check_hygiene()
    check_cnsa_doc()
    check_links()
    check_traceability()
    check_cross_references()
    check_stpa()

    if errors:
        print("Validation FAILED:")
        for message in errors:
            print(f"  - {message}")
        return 1
    print("Validation passed: contracts, constants, lockfile, hygiene, CNSA documentation, traceability and STPA consistency.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
