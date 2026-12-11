#!/usr/bin/env python3
"""Validate contracts and keep code, contracts, lockfile and docs consistent.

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
        data = json.loads(read(path))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"{path}: cannot parse JSON: {exc}")
        return {}
    return data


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


MARKDOWN_LINK = re.compile(r"\]\(\s*https?://")


def rust_constants(path: str) -> tuple[dict[str, str], dict[str, int]]:
    text = read(path)
    strings = dict(re.findall(r'pub const (\w+): &str = "([^"]*)";', text))
    numbers: dict[str, int] = {}
    for name, expr in re.findall(r"pub const (\w+): usize = ([^;]+);", text):
        expr = expr.strip()
        if expr.isdigit():
            numbers[name] = int(expr)
        else:  # e.g. MAX_SSID_BYTES + 1
            match = re.fullmatch(r"(\w+)\s*\+\s*(\d+)", expr)
            if match and match.group(1) in numbers:
                numbers[name] = numbers[match.group(1)] + int(match.group(2))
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
        "telemetryUrl": consts.get("KEY_TELEMETRY_URL"),
    }, "NVS keys mismatch")

    expected_uuids = {
        "wifi_ssid": consts.get("SSID_CHAR_UUID"),
        "wifi_password": consts.get("PASS_CHAR_UUID"),
        "telemetry_url": consts.get("URL_CHAR_UUID"),
        "wifi_status": consts.get("STATUS_CHAR_UUID"),
    }
    by_name = {c.get("name"): c for c in ble.get("characteristics", [])}
    check(set(by_name) == set(expected_uuids), "characteristic names differ from the expected set")
    for name, uuid in expected_uuids.items():
        check(by_name.get(name, {}).get("uuid") == uuid, f"{name}: UUID differs from contract.rs")

    # REQ-SEC-004: every characteristic requires an encrypted AND authenticated link.
    for name, char in by_name.items():
        props = set(char.get("properties", []))
        if "WRITE" in props:
            check({"WRITE_ENC", "WRITE_AUTHEN"} <= props, f"{name}: WRITE lacks ENC/AUTHEN")
        if "READ" in props:
            check({"READ_ENC", "READ_AUTHEN"} <= props, f"{name}: READ lacks ENC/AUTHEN")
    check(by_name.get("wifi_status", {}).get("allowedValues") ==
          ["disconnected", "connecting:<ssid>", "connected:<ipv4>", "connected"],
          "wifi_status allowedValues changed (update format_wifi_status docs/tests)")

    limits = ble.get("limits", {})
    for key, const in {
        "ssidMaxBytes": "MAX_SSID_BYTES",
        "passphraseMinBytes": "MIN_PASSPHRASE_BYTES",
        "passphraseMaxBytes": "MAX_PASSPHRASE_BYTES",
        "passphraseHexBytes": "PSK_HEX_BYTES",
        "telemetryUrlMaxBytes": "MAX_URL_BYTES",
        "writeMaxBytes": "MAX_WRITE_BYTES",
    }.items():
        check(limits.get(key) == nums.get(const), f"limit {key} != {const}")
    check(nums.get("NVS_URL_BUF_BYTES") == nums.get("MAX_URL_BYTES", 0) + 1,
          "NVS URL buffer must be MAX_URL_BYTES + 1 (value + NUL)")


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
    check(telem.get("required") == ["device", "tick"], "required must be [device, tick]")
    check(telem.get("additionalProperties") is False, "additionalProperties must be false")
    props = telem.get("properties", {})
    check(props.get("device", {}).get("const") == consts.get("DEVICE_ID"), "device const != DEVICE_ID")
    tick = props.get("tick", {})
    check(tick.get("type") == "integer" and tick.get("minimum") == 0
          and tick.get("maximum") == 4294967295, "tick must be an integer in 0..=u32::MAX")


def check_firmware_uuids(consts: dict[str, str]) -> None:
    expected = {consts.get(k) for k in (
        "PROV_SERVICE_UUID", "SSID_CHAR_UUID", "PASS_CHAR_UUID", "URL_CHAR_UUID", "STATUS_CHAR_UUID")}
    found = set(re.findall(r'uuid128!\("([0-9a-fA-F-]{36})"\)', read("src/firmware.rs")))
    check(found == expected, f"uuid128! literals in firmware.rs {sorted(found)} != contract {sorted(x for x in expected if x)}")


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

    changelog = read("CHANGELOG.md")
    check(f"## [{version}]" in changelog, f"CHANGELOG.md has no entry for {version}")

    toolchain = tomllib.loads(read("rust-toolchain.toml"))["toolchain"]["channel"]
    workflow = read(".github/workflows/build.yml")
    check(re.search(rf'^\s*RUST_TOOLCHAIN:\s*"?{re.escape(toolchain)}"?\s*$', workflow, re.M) is not None,
          "RUST_TOOLCHAIN in build.yml differs from rust-toolchain.toml")
    check(bool(re.fullmatch(r"\d+\.\d+\.\d+", toolchain)),
          f"rust-toolchain.toml should pin an exact stable release, found '{toolchain}'")
    check("rust-src" in tomllib.loads(read("rust-toolchain.toml"))["toolchain"].get("components", []),
          "rust-toolchain.toml must include rust-src (build-std)")

    config_text = read(".cargo/config.toml")
    config = tomllib.loads(config_text)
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
    # Markdown-link artefacts pasted from rendered text (found in 0.1.0 sources).
    for path in [*ROOT.glob("src/**/*.rs"), *ROOT.glob("tests/**/*.rs"), *ROOT.glob("contracts/*.json"),
                 *ROOT.glob(".github/**/*.yml"), *ROOT.glob("scripts/*.py")]:
        # The regression test in tests/ deliberately contains one such string.
        if path.name == "provisioning_validation.rs":
            continue
        check(not MARKDOWN_LINK.search(path.read_text(encoding="utf-8")),
              f"{path.relative_to(ROOT)}: markdown link syntax inside a source/contract file")
    # No cleartext URLs or private/loopback IP literals in production code.
    private_ip = re.compile(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|127\.\d+\.\d+\.\d+)\b")
    for path in ROOT.glob("src/**/*.rs"):
        text = path.read_text(encoding="utf-8")
        check("http://" not in text, f"{path.relative_to(ROOT)}: cleartext http:// literal in production code")
        check(not private_ip.search(text), f"{path.relative_to(ROOT)}: hard-coded IP address in production code")
        check("#[cfg(test)]" not in text, f"{path.relative_to(ROOT)}: unit tests belong in tests/, not src/")
    # No build-time credential injection.
    firmware = read("src/firmware.rs")
    for pattern in (r"\bWIFI_SSID\b", r"\bWIFI_PASS\b", r"\bTELEMETRY_URL\b", r"option_env!"):
        check(not re.search(pattern, firmware),
              f"src/firmware.rs: build-time configuration matching {pattern} is not allowed")
    # The release workflow must never enable the lab feature.
    workflow = read(".github/workflows/build.yml")
    builds = re.findall(r"^\s*(?:run:\s*)?cargo (?:build|fw)\b[^\n]*", workflow, re.M)
    check(any("cargo fw --locked" in b for b in builds), "workflow must build with `cargo fw --locked`")
    check(all("insecure-lab" not in b for b in builds), "release build command must not enable insecure-lab")
    # Reproducibility and least privilege.
    runners = re.findall(r"^\s*runs-on:\s*(\S+)\s*$", workflow, re.M)
    check(bool(runners) and all(re.fullmatch(r"ubuntu-\d+\.\d+", r) for r in runners),
          f"workflow must pin runner images (for example ubuntu-24.04), found {runners}")
    check(workflow.count('RUSTC_BOOTSTRAP: "1"') == 1,
          "RUSTC_BOOTSTRAP must be set in exactly one place (the firmware build step)")
    check(re.search(r"^permissions:\s*\n\s+contents:\s*read\s*$", workflow, re.M) is not None,
          "workflow permissions must be contents: read only")
    check("dtolnay/rust-toolchain" not in workflow, "toolchain must be installed with rustup, not a third-party action")


def check_traceability() -> None:
    doc = read("docs/REQUIREMENTS-TRACEABILITY.md")
    referenced = set(re.findall(r"`(req_[a-z0-9_]+)`", doc))
    defined: set[str] = set()
    for path in ROOT.glob("tests/*.rs"):
        defined |= set(re.findall(r"^fn (req_[a-z0-9_]+)\(", path.read_text(encoding="utf-8"), re.M))
    check(not (referenced - defined), f"traceability doc references unknown tests: {sorted(referenced - defined)}")
    check(not (defined - referenced), f"tests missing from traceability doc: {sorted(defined - referenced)}")


def main() -> int:
    ble = load_json("contracts/ble-provisioning-contract.json")
    telem = load_json("contracts/http-telemetry-contract.json")
    for path, data in (("ble", ble), ("telemetry", telem)):
        check(not any(MARKDOWN_LINK.search(s) or "[http" in s for s in walk_strings(data)),
              f"{path} contract contains markdown link artefacts")
    consts, nums = rust_constants("src/contract.rs")
    if ble:
        check_ble(ble, consts, nums)
    if telem:
        check_telemetry(telem, consts)
    check_firmware_uuids(consts)
    check_lock_and_manifest()
    check_hygiene()
    check_traceability()

    if errors:
        print("Validation FAILED:")
        for message in errors:
            print(f"  - {message}")
        return 1
    print("Validation passed: contracts, constants, lockfile, hygiene and traceability.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
