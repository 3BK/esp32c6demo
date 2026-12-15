#!/usr/bin/env python3
"""Validate contracts and keep code, contracts, layout, workflow and docs consistent.

Standard library only (Python 3.11+ for tomllib). Run from anywhere:

    python3 scripts/validate_contracts.py

Exit status is 0 when every check passes, 1 otherwise. Run in CI by the "contracts" job of
.github/workflows/build.yml.

Where no Rust compiler is available this script also stands in for parts of one (exhaustive `match`
on the project's enums, resolvable imports). It is **not** a compiler: nothing in this package has
been compiled (docs/BUILD-AND-TEST.md).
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
    "docs/BLE-LAYER.md", "docs/ENTERPRISE-WIFI.md", "docs/KEY-PROTECTION.md",
)
REQUIRED_FILES = (
    "Cargo.toml", "rust-toolchain.toml", "partitions.csv", ".cargo/config.toml", ".github/workflows/build.yml",
    "contracts/ble-provisioning-contract.json", "contracts/http-telemetry-contract.json",
    "certs/collector-ca.pem",
    "scripts/validate_contracts.py", "scripts/check_enterprise_credentials.py",
    "scripts/pbes2_reference.py", "scripts/vault_reference.py",
    "src/lib.rs", "src/main.rs", "src/config.rs", "src/contract.rs", "src/der.rs", "src/enterprise.rs",
    "src/gatt.rs", "src/guard.rs", "src/keystore.rs", "src/pbes2.rs", "src/pem.rs", "src/reset.rs",
    "src/secret.rs", "src/status.rs", "src/telemetry.rs", "src/txn.rs", "src/vault.rs",
    "src/hmac_vault.rs", "src/kvstore.rs", "src/watchdog.rs", "src/clock.rs", "src/partition_table.rs",
    "src/fw/mod.rs", "src/fw/boot.rs", "src/fw/shared.rs", "src/fw/storage.rs", "src/fw/vault_hw.rs",
    "src/fw/ble.rs", "src/fw/wifi.rs", "src/fw/telemetry.rs", "src/fw/https.rs", "src/fw/hmi.rs",
    "src/fw/control.rs", "src/fw/supervisor.rs", "src/fw/libc_shim.rs",
)
# What 0.9.0 removed. None of it may come back (REQ-EMB-006).
FORBIDDEN_PATHS = (
    "components", "sdkconfig.defaults", "sdkconfig.defaults.tee", "build.rs",
    "src/firmware.rs", "src/platform.rs", "src/storage.rs", "src/tee.rs", "src/ble_common.rs",
    "src/ble_idf.rs", "src/ble_wrapper.rs",
)
FORBIDDEN_CRATES = re.compile(r"^\s*(esp-idf-\w+|esp32-nimble|embuild|esp-idf-sys|freertos\S*)\s*=", re.M | re.I)
CONFIG_CHARACTERISTICS = (
    "wifi_ssid", "wifi_password", "wifi_mode", "telemetry_url", "provisioning_commit",
    "wifi_identity", "enterprise_chain", "enterprise_key", "enterprise_key_passphrase",
    "enterprise_kek",
)
ENTERPRISE_FIELDS = ["wifi_ssid", "enterprise_kek", "wifi_identity", "enterprise_chain", "enterprise_key",
                     "enterprise_key_passphrase", "telemetry_url"]
MARKDOWN_LINK = re.compile(r"\]\(\s*https?://")
# Source files whose header must say what was not verified (REQ-BLD-010).
HONESTY_HEADERS = ("ble", "wifi", "https", "vault_hw", "storage", "boot", "supervisor", "hmi", "telemetry")
CHECKED_ENUMS = {
    "ConfigField": "src/config.rs", "ConfigError": "src/config.rs", "WifiMode": "src/config.rs",
    "ProvisioningState": "src/config.rs", "CommitReadiness": "src/config.rs",
    "Characteristic": "src/gatt.rs", "RejectReason": "src/gatt.rs", "WriteOutcome": "src/gatt.rs",
    "WritePlan": "src/gatt.rs",
    "KeyProtection": "src/keystore.rs", "VaultError": "src/vault.rs", "RecordError": "src/vault.rs",
    "WifiSecurity": "src/status.rs", "Pbes2Error": "src/pbes2.rs", "EcKeyError": "src/der.rs",
    "PemError": "src/pem.rs", "Prf": "src/der.rs", "StoreError": "src/kvstore.rs",
    "Task": "src/watchdog.rs", "Verdict": "src/watchdog.rs",
}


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

def blank_rust(text: str) -> str:
    """Replace the contents of comments, strings and character literals by spaces (length preserved), so
    brace and comma counting cannot be fooled by them."""
    out = list(text)
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i)
            i = j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out[i:j] = [" " if ch != "\n" else "\n" for ch in text[i:j]]
            i = j
        elif c == "r" and re.match(r'r#*"', text[i:i + 8]):
            hashes = re.match(r"r(#*)\"", text[i:]).group(1)
            end = text.find('"' + hashes, i + 2 + len(hashes))
            end = n if end < 0 else end + 1 + len(hashes)
            out[i + 1:end - 1] = [" " if ch != "\n" else "\n" for ch in text[i + 1:end - 1]]
            i = end
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out[i + 1:j] = [" " if ch != "\n" else "\n" for ch in text[i + 1:j]]
            i = j + 1
        elif c == "'" and re.match(r"'(\\.[^']*|[^\\'])'", text[i:i + 12]):
            m = re.match(r"'(\\.[^']*|[^\\'])'", text[i:i + 12])
            out[i + 1:i + m.end() - 1] = " " * (m.end() - 2)
            i += m.end()
        else:
            i += 1
    return "".join(out)

def enum_variants(root: Path, name: str, path: str) -> list[str]:
    text = blank_rust((root / path).read_text(encoding="utf-8"))
    found = re.search(rf"pub enum {name}\b[^{{]*\{{", text)
    if not found:
        return []
    depth, i = 1, found.end()
    start = i
    while i < len(text) and depth:
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        i += 1
    body = text[start:i - 1]
    top, depth, level0 = [], 0, []
    for ch in body:
        if ch in "{(":
            depth += 1
        elif ch in "})":
            depth -= 1
        level0.append(ch if depth == 0 or ch in "{(})" and depth <= 1 else " ")
    return re.findall(r"(?:^|[,{}])\s*(?:#\[[^\]]*\]\s*)*([A-Z]\w*)\s*(?=[,({}]|$)", "".join(level0).replace("\n", " "))

def match_arms(text: str, open_brace: int) -> tuple[list[str], int]:
    """The patterns of the arms of the match whose body opens at `open_brace`, and where it ends."""
    patterns, i, n = [], open_brace + 1, len(text)
    while i < n:
        depth, start = 0, i
        while i < n:
            ch = text[i]
            if depth == 0 and text.startswith("=>", i):
                break
            if depth == 0 and ch == "}":
                return patterns, i
            depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(ch, 0)
            i += 1
        if i >= n:
            break
        patterns.append(text[start:i].strip())
        i += 2
        while i < n and text[i].isspace():
            i += 1
        if i < n and text[i] == "{":
            depth = 0
            while i < n:
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
                if depth == 0:
                    break
            while i < n and text[i].isspace():
                i += 1
            if i < n and text[i] == ",":
                i += 1
        else:
            depth = 0
            while i < n:
                ch = text[i]
                if depth == 0 and ch in ",}":
                    break
                depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(ch, 0)
                i += 1
            if i < n and text[i] == ",":
                i += 1
    return patterns, i

def exhaustiveness_errors(root: Path) -> list[str]:
    """A `match` whose arms all name variants of one of our enums must cover every variant or end with a
    catch-all arm. Rust refuses anything else (E0004), and a missing arm is easy to leave behind when a
    variant is added (0.7.0 shipped such a match in tests/provisioning_lifecycle.rs)."""
    variants = {name: enum_variants(root, name, path) for name, path in CHECKED_ENUMS.items()}
    problems = []
    files = sorted(list((root / "src").rglob("*.rs")) + list((root / "tests").rglob("*.rs")))
    for path in files:
        raw = path.read_text(encoding="utf-8")
        text = blank_rust(raw)
        for keyword in re.finditer(r"\bmatch\b", text):
            i, depth = keyword.end(), 0
            while i < len(text) and not (text[i] == "{" and depth == 0):
                depth += {"(": 1, "[": 1, ")": -1, "]": -1}.get(text[i], 0)
                i += 1
            if i >= len(text):
                continue
            patterns, _end = match_arms(text, i)
            if not patterns:
                continue
            impls = re.findall(r"\bimpl(?:<[^>{]*>)?\s+(?:[\w:<>, ]+?\s+for\s+)?(\w+)", text[:keyword.start()])
            self_enum = impls[-1] if impls else None
            covered: set[str] = set()
            enums: set[str] = set()
            judged = True
            catch_all = False
            for pattern in patterns:
                for alternative in (a.strip() for a in pattern.split("|")):
                    alternative = alternative.lstrip("&").strip()
                    qualified = re.match(r"(\w+)::(\w+)", alternative)
                    if alternative == "_" or re.fullmatch(r"[a-z_]\w*", alternative):
                        catch_all = True
                    elif qualified:
                        enum = self_enum if qualified.group(1) == "Self" else qualified.group(1)
                        if enum not in variants:
                            judged = False
                        else:
                            enums.add(enum)
                            if " if " not in " " + pattern + " ":
                                covered.add(qualified.group(2))
                    else:
                        judged = False
            if not judged or catch_all or len(enums) != 1:
                continue
            enum = next(iter(enums))
            missing = [v for v in variants[enum] if v not in covered]
            if missing:
                line = raw.count("\n", 0, keyword.start()) + 1
                problems.append(f"{path.relative_to(root).as_posix()}:{line}: match on {enum} does not cover {missing} and has no catch-all arm (E0004)")
    return problems

def check_exhaustive_matches() -> None:
    for problem in exhaustiveness_errors(ROOT):
        errors.append(problem)

def public_items(path: Path) -> set[str]:
    text = blank_rust(path.read_text(encoding="utf-8"))
    names = set(re.findall(
        r"^\s*pub(?:\([^)]*\))?\s+(?:(?:const|unsafe|async|extern\s+\"C\")\s+)*(?:fn|struct|enum|trait|type|const|static|mod)\s+(\w+)",
        text, re.M))
    for reexport in re.findall(r"^\s*pub use [^;]*?(?:::\{([^}]*)\}|::(\w+));", text, re.M):
        names |= {n.strip().split(" as ")[-1] for n in (reexport[0] or reexport[1]).split(",") if n.strip()}
    return names

def expand_use(tree: str) -> list[list[str]]:
    """`a::{b, c::{d, e}}` -> [[a, b], [a, c, d], [a, c, e]] (an `as` rename keeps the original name)."""
    tree = tree.strip()
    brace = tree.find("{")
    if brace < 0:
        return [[part.strip() for part in tree.split(" as ")[0].split("::")]]
    prefix = [part for part in tree[:brace].split("::") if part.strip()]
    depth, pieces, current = 0, [], ""
    for ch in tree[brace + 1:tree.rindex("}")]:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        if ch == "," and depth == 0:
            pieces.append(current)
            current = ""
        else:
            current += ch
    pieces.append(current)
    out: list[list[str]] = []
    for piece in pieces:
        if piece.strip():
            out += [[part.strip() for part in prefix] + sub for sub in expand_use(piece)]
    return out

def import_errors(root: Path) -> list[str]:
    """Every name imported from the library crate (`esp32c6_embassy_demo::m::X`, `crate::m::X`) or from
    the shared test helpers (`common::X`) must be declared `pub` there. A renamed or removed constant is
    then found without compiling."""
    lib_modules = {f.stem: f for f in (root / "src").glob("*.rs")}
    helper_modules = {"common": root / "tests" / "common" / "mod.rs",
                      "common::vault": root / "tests" / "common" / "vault.rs",
                      "common::pki": root / "tests" / "common" / "pki.rs",
                      "common::flash": root / "tests" / "common" / "flash.rs"}
    cache: dict[Path, set[str]] = {}

    def items(path: Path) -> set[str]:
        if path not in cache:
            cache[path] = public_items(path)
        return cache[path]

    problems = []
    files = sorted(list((root / "src").rglob("*.rs")) + list((root / "tests").glob("*.rs")))
    for path in files:
        text = blank_rust(path.read_text(encoding="utf-8"))
        for statement in re.finditer(r"^\s*use\s+([^;]+);", text, re.M):
            for parts in expand_use(" ".join(statement.group(1).split())):
                if not parts:
                    continue
                if parts[0] in ("esp32c6_embassy_demo", "crate") and len(parts) >= 3:
                    if parts[0] == "crate" and path.parent.name == "src" and path.stem not in lib_modules:
                        continue
                    module, name = parts[1], parts[2]
                    target = lib_modules.get(module)
                    if target is not None and name not in ("self", "*") and name not in items(target):
                        problems.append(f"{path.relative_to(root).as_posix()}: `{parts[0]}::{module}::{name}` is not a pub item of src/{module}.rs")
                elif parts[0] == "common" and path.parent.name == "tests":
                    sub = "common::" + parts[1] if len(parts) >= 3 and "common::" + parts[1] in helper_modules else "common"
                    name = parts[2] if sub != "common" else parts[1]
                    if name not in ("self", "*") and name not in items(helper_modules[sub]):
                        problems.append(f"{path.relative_to(root).as_posix()}: `{'::'.join(parts)}` is not a pub item of the test helpers")
    return problems

def check_rust_imports() -> None:
    for problem in import_errors(ROOT):
        errors.append(problem)

def rust_constants_v2(path: str) -> tuple[dict[str, str], dict[str, int]]:
    """String and integer constants of src/contract.rs. Integers may be decimal or hex (with `_`) and may be
    simple `+ - *` expressions over earlier constants."""
    text = read(path)
    strings = dict(re.findall(r'pub const (\w+): &str = "([^"]*)";', text))
    numbers: dict[str, int] = {}
    for name, expr in re.findall(r"pub const (\w+): (?:usize|u32|u64|u8|u16) = ([^;]+);", text):
        expr = re.sub(r"\bas\s+\w+", "", expr)
        def sub(match: re.Match) -> str:
            token = match.group(0)
            if token in numbers:
                return str(numbers[token])
            return token
        expr2 = re.sub(r"\b[A-Z][A-Z0-9_]*\b", sub, expr).replace("_", "")
        if re.fullmatch(r"[0-9a-fA-Fx+\-* ()]+", expr2):
            try:
                numbers[name] = int(eval(expr2, {"__builtins__": {}}))  # noqa: S307 - digits and operators only
            except Exception:  # noqa: BLE001
                pass
    return strings, numbers


def uuid_le(uuid: str) -> list[int]:
    return list(bytes.fromhex(uuid.replace("-", ""))[::-1])


def check_ble(ble: dict, consts: dict[str, str], nums: dict[str, int]) -> None:
    check(ble.get("contractVersion") == consts.get("BLE_CONTRACT_VERSION"),
          "BLE contract version differs from BLE_CONTRACT_VERSION in src/contract.rs")
    check(ble.get("serviceUuid") == consts.get("PROV_SERVICE_UUID"), "BLE service UUID differs from src/contract.rs")
    check(ble.get("targetDevice", "").lower().startswith("esp32-c6") or "esp32c6" in ble.get("targetDevice", "").lower(),
          "BLE contract targetDevice must name the ESP32-C6")
    characteristics = {c["name"]: c for c in ble.get("characteristics", [])}
    expected = set(CONFIG_CHARACTERISTICS) | {"wifi_status"}
    check(set(characteristics) == expected, f"BLE contract characteristics differ: {sorted(set(characteristics) ^ expected)}")
    for name in CONFIG_CHARACTERISTICS:
        properties = set(characteristics.get(name, {}).get("properties", []))
        check("WRITE" in properties and "READ" not in properties and "NOTIFY" not in properties,
              f"{name}: configuration characteristics are write-only")
        check({"WRITE_ENC", "WRITE_AUTHEN"} <= properties, f"{name}: must require an encrypted and authenticated link")
    status = set(characteristics.get("wifi_status", {}).get("properties", []))
    check({"READ", "NOTIFY", "READ_ENC", "READ_AUTHEN"} <= status and "WRITE" not in status,
          "wifi_status must be read/notify over a secure link and not writable")
    # The GATT table in src/fw/ble.rs must carry exactly the contract's UUIDs.
    ble_rs = read("src/fw/ble.rs")
    in_code = set(re.findall(r'uuid = "([0-9a-f-]{36})"', ble_rs))
    in_contract = {c["uuid"] for c in characteristics.values()} | {ble.get("serviceUuid", "")}
    check(in_code == in_contract, f"src/fw/ble.rs UUIDs differ from the contract: {sorted(in_code ^ in_contract)}")
    match = re.search(r"const SERVICE_UUID_LE: \[u8; 16\] = \[([^\]]+)\];", ble_rs)
    le = [int(token, 16) for token in re.findall(r"0x[0-9a-fA-F]{2}", match.group(1))] if match else []
    check(le == uuid_le(ble.get("serviceUuid", "00000000-0000-0000-0000-000000000000")),
          "SERVICE_UUID_LE in src/fw/ble.rs is not the little-endian form of the service UUID")
    check("MAX_BLE_CONNECTIONS" in nums and "const CONNECTIONS_MAX: usize = 1;" in ble_rs
          and nums["MAX_BLE_CONNECTIONS"] == 1 and ble.get("security", {}).get("maxConnections") == 1,
          "one BLE connection: contract, constant and src/fw/ble.rs must agree")
    sec = ble.get("security", {})
    check(sec.get("bonding") is False, "BLE security: bonding must be false")
    check("DisplayOnly" in sec.get("ioCapability", ""), "BLE security: ioCapability must be DisplayOnly")
    lockout = sec.get("pairingLockout", {})
    for key, const in (("maxFailures", "MAX_PAIRING_FAILURES"), ("baseMs", "PAIRING_LOCKOUT_BASE_MS"),
                       ("maxMs", "PAIRING_LOCKOUT_MAX_MS")):
        check(lockout.get(key) == nums.get(const), f"pairingLockout.{key} differs from {const}")
    # Key store, storage, scheduling, vault.
    key_store = ble.get("keyStore", {})
    check(key_store.get("levels") == ["none", "hw-sealed", "hardware-resident"], "keyStore.levels must be none, hw-sealed, hardware-resident")
    check(key_store.get("requiredByDefault") == "hw-sealed", "keyStore.requiredByDefault must be hw-sealed")
    check(key_store.get("requiredWithFeature") == {"insecure-lab": "none"}, "keyStore.requiredWithFeature must be insecure-lab: none")
    storage = ble.get("storage", {})
    check(storage.get("partition") == consts.get("CONFIG_PARTITION_LABEL"), "storage.partition differs from CONFIG_PARTITION_LABEL")
    check(storage.get("slotBytes") == nums.get("STORE_SLOT_BYTES") and storage.get("slots") == 2, "storage slot size or count differs")
    keys = storage.get("keys", {})
    for field, const in (("ssid", "KEY_WIFI_SSID"), ("password", "KEY_WIFI_PASS"), ("mode", "KEY_WIFI_MODE"),
                         ("telemetryUrl", "KEY_TELEMETRY_URL"), ("identity", "KEY_WIFI_IDENTITY"),
                         ("chain", "KEY_ENT_CHAIN"), ("provisioned", "KEY_PROV_DONE"), ("sealedKey", "KEY_ENT_SEALED")):
        check(keys.get(field) == consts.get(const), f"storage.keys.{field} differs from {const}")
    sched = ble.get("scheduling", {})
    for key, const in (("pbkdf2SliceIterations", "PBKDF2_SLICE_ITERATIONS"), ("watchdogTimeoutMs", "WATCHDOG_TIMEOUT_MS"),
                       ("livenessDeadlineMs", "LIVENESS_DEADLINE_MS"), ("supervisorPeriodMs", "SUPERVISOR_PERIOD_MS")):
        check(sched.get(key) == nums.get(const), f"scheduling.{key} differs from {const}")
    kek = ble.get("kek", {})
    check(kek.get("bits") == 256 and kek.get("initCommand") == consts.get("KEK_INIT_COMMAND")
          and kek.get("neverReadable") is True and kek.get("singleUse") is True,
          "kek block: 256 bits, kek-init, never readable, single use")
    vault = ble.get("vault", {})
    check(vault.get("ivBits") == 8 * nums.get("VAULT_IV_BYTES", -1) and vault.get("tagBits") == 8 * nums.get("VAULT_TAG_BYTES", -1)
          and vault.get("aead") == "AES-256-GCM" and vault.get("associatedData") == "none",
          "vault block: AES-256-GCM, 96-bit IV, 128-bit tag, no associated data")
    limits = ble.get("limits", {})
    for key, const in (("ssidMaxBytes", "MAX_SSID_BYTES"), ("passphraseMinBytes", "MIN_PASSPHRASE_BYTES"),
                       ("passphraseMaxBytes", "MAX_PASSPHRASE_BYTES"), ("telemetryUrlMaxBytes", "MAX_URL_BYTES"),
                       ("writeMaxBytes", "MAX_WRITE_BYTES"), ("identityMaxBytes", "MAX_IDENTITY_BYTES"),
                       ("enterpriseChainMaxBytes", "MAX_ENT_CHAIN_BYTES"), ("enterpriseKeyMaxBytes", "MAX_ENT_KEY_BYTES"),
                       ("pbkdf2MinIterations", "MIN_PBKDF2_ITERATIONS"), ("pbkdf2MaxIterations", "MAX_PBKDF2_ITERATIONS"),
                       ("factoryResetHoldMs", "RESET_HOLD_MS"), ("vaultKekBytes", "VAULT_KEK_BYTES"),
                       ("maxSealedDerBytes", "MAX_SEALED_DER_BYTES")):
        check(limits.get(key) == nums.get(const), f"limits.{key} differs from {const}")
    required = ble.get("provisioning", {}).get("requiredFields", {})
    for mode in ("wpa3-enterprise", "wpa2-enterprise"):
        check(required.get(mode) == ENTERPRISE_FIELDS, f"requiredFields.{mode} differs from the enterprise field list")
    attributes = ble.get("attErrors", {})
    check(len(attributes) >= 10, "attErrors must list the application error codes")
    blob = json.dumps(ble)
    for stale in ("NimBLE", "nimble", "esp32-nimble", "NVS", "tee-sealed", "TEE-held", "FreeRTOS"):
        # The storage note names NVS once, as history of 0.8.0.
        if stale == "NVS" and "0.8.0 used the ESP-IDF NVS namespace" in blob:
            continue
        check(stale not in blob, f"BLE contract still mentions '{stale}'")


def check_telemetry(telem: dict, consts: dict[str, str]) -> None:
    check(telem.get("contractVersion") == consts.get("TELEMETRY_CONTRACT_VERSION"), "telemetry contract version differs from src/contract.rs")
    transport = telem.get("transport", {})
    check(transport.get("scheme") == "https" and transport.get("serverCertificateValidation") == "required"
          and transport.get("timeoutSeconds") == 10 and transport.get("minimumTlsVersion") == "1.2",
          "telemetry transport: https, validation required, 10 s, TLS 1.2 minimum")
    check("clock" in transport.get("clockRequirement", "").lower(), "telemetry transport must state the clock requirement")
    policy = telem.get("collectorTlsPolicy", {})
    check("TLS_AES_256_GCM_SHA384" in policy.get("cipherSuites", []) and "AES-128" in policy.get("notAllowed", []),
          "collector TLS policy must list AES-256-GCM-SHA384 and forbid AES-128")
    props = telem.get("properties", {})
    check("device" in props and "tick" in props, "telemetry payload must define device and tick")


def check_layout() -> None:
    for path in REQUIRED_FILES + REQUIRED_DOCS:
        check((ROOT / path).exists(), f"missing file: {path}")
    for path in FORBIDDEN_PATHS:
        check(not (ROOT / path).exists(), f"{path} was removed in 0.9.0 (Embassy, no ESP-IDF) and must not come back")
    root_rs = [p.name for p in ROOT.glob("*.rs")]
    check(not root_rs, f"no Rust files may sit at the repository root: {root_rs}")
    # partitions.csv against the code
    rows = {}
    for line in read("partitions.csv").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            cells = [c.strip() for c in line.split(",")]
            if len(cells) >= 5:
                rows[cells[0]] = cells
    consts, nums = rust_constants_v2("src/contract.rs")
    storage_rs = read("src/fw/storage.rs")
    handle_bytes = re.search(r"HANDLE_PARTITION_BYTES: usize = (\d+);", storage_rs)
    handle_label = re.search(r'HANDLE_PARTITION_LABEL: &str = "([^"]+)";', storage_rs)
    cfg = rows.get(consts.get("CONFIG_PARTITION_LABEL", "?"))
    handle = rows.get(handle_label.group(1) if handle_label else "?")
    check(cfg is not None, "partitions.csv has no row for CONFIG_PARTITION_LABEL")
    check(handle is not None, "partitions.csv has no row for HANDLE_PARTITION_LABEL")
    spans = []
    for name, row in rows.items():
        try:
            offset, size = int(row[3], 0), int(row[4], 0)
        except ValueError:
            check(False, f"partitions.csv: {name} has no numeric offset and size (the code reads fixed layouts)")
            continue
        spans.append((offset, offset + size, name))
        check(offset % 0x1000 == 0 and size % 0x1000 == 0, f"partitions.csv: {name} is not sector aligned")
    spans.sort()
    for (a0, a1, an), (b0, b1, bn) in zip(spans, spans[1:]):
        check(a1 <= b0, f"partitions.csv: {an} overlaps {bn}")
    if cfg:
        check(int(cfg[4], 0) == nums.get("STORE_REGION_BYTES"), "partitions.csv: app_cfg size must be STORE_REGION_BYTES")
    if handle and handle_bytes:
        check(int(handle[4], 0) == int(handle_bytes.group(1)) == 4096, "partitions.csv: kek_slot must be one 4096-byte sector")
    check(nums.get("STORE_SLOT_BYTES", 0) % 4096 == 0 and nums.get("STORE_REGION_BYTES") == 2 * nums.get("STORE_SLOT_BYTES", 0),
          "the store region is two slots of whole sectors")
    check(nums.get("STORE_MAX_PAYLOAD_BYTES", 0) >= nums.get("MAX_ENT_CHAIN_BYTES", 1 << 30) + nums.get("MAX_VAULT_RECORD_BYTES", 1 << 30) + 1200,
          "a store slot must hold the largest enterprise image (chain + sealed record + the other fields)")


# Crates that must not be in the firmware (the 0.8.0 ESP-IDF stack).
FORBIDDEN_NAME = re.compile(r"^(esp-idf-\w+|esp32-nimble|embuild)$")
ROOT_PACKAGE = "esp32c6-embassy-demo"
OLD_ROOT_PACKAGE = "esp32c6-freertos-demo"  # the package name of 0.8.0: a lock file that has it is the old one
# Crates of which the firmware may contain exactly ONE version. Two versions do not merely bloat the image:
# two embassy-executor versions mean the tasks and the Spawner come from a different executor than the one
# esp-rtos runs, and two bt-hci versions mean the BLE host and the radio's controller implement different
# traits. Both fail the firmware build (the first Cargo.lock of 0.9.0 had both).
SINGLE_VERSION = ("embassy-executor", "bt-hci", "esp-hal", "esp-radio", "embassy-time", "embassy-net-driver")


def lock_report(text: str) -> tuple[list[str], list[str]]:
    """Problems and notes for the text of a Cargo.lock.

    A lock file lists the dependencies of EVERY target and every cfg, so an ESP-IDF crate that only a crate
    for another target would use still appears in it (mbedtls-rs-sys 0.4 lists esp-idf-sys for its ESP-IDF
    target). Whether such a crate is built for THIS firmware is a question for `cargo tree --target
    riscv32imac-unknown-none-elf`, which the `Forbidden dependencies` step of the firmware job asks. So here
    only these are errors: the lock file is the old 0.8.0 one, it is not this package's, this package itself
    depends on a forbidden crate, a crate of SINGLE_VERSION appears twice, or a registry package has no
    checksum. A transitive forbidden crate is reported as a note naming the crate that requires it."""
    problems: list[str] = []
    notes: list[str] = []
    try:
        packages = tomllib.loads(text).get("package", [])
    except tomllib.TOMLDecodeError as exc:
        return [f"Cargo.lock: cannot parse it as TOML: {exc}"], notes
    names = {package.get("name") for package in packages}
    if OLD_ROOT_PACKAGE in names:
        return [f"Cargo.lock is the 0.8.0 lock file (it has the package {OLD_ROOT_PACKAGE}): delete it, then run the "
                "workflow once with generate_lock ticked and commit the Cargo.lock artifact it produces"], notes
    if ROOT_PACKAGE not in names:
        problems.append(f"Cargo.lock does not describe this package (no package named {ROOT_PACKAGE})")
    versions: dict[str, list[str]] = {}
    required_by: dict[str, set[str]] = {}
    for package in packages:
        versions.setdefault(str(package.get("name")), []).append(str(package.get("version")))
        for dependency in package.get("dependencies", []):
            crate = dependency.split(" ")[0]
            required_by.setdefault(crate, set()).add(str(package.get("name")))
    for crate in sorted(name for name in names if name and FORBIDDEN_NAME.match(name)):
        who = sorted(required_by.get(crate, set()))
        if ROOT_PACKAGE in who:
            problems.append(f"Cargo.lock: {crate} is a direct dependency of {ROOT_PACKAGE}")
        else:
            notes.append(
                f"Cargo.lock lists {crate}, required by {', '.join(who) or 'nothing in the lock file'}. A lock file "
                "covers every target, so that alone is not an error; the `Forbidden dependencies` step of the "
                f"firmware job checks the real graph (cargo tree -i {crate} --target riscv32imac-unknown-none-elf)")
    for crate in SINGLE_VERSION:
        found = sorted(set(versions.get(crate, [])))
        if len(found) > 1:
            problems.append(
                f"Cargo.lock has {len(found)} versions of {crate} ({', '.join(found)}); the firmware needs exactly one. "
                f"See who wants which: cargo tree -i {crate} --target riscv32imac-unknown-none-elf --locked. "
                "Align the requirement in Cargo.toml (its DEPENDENCIES comment lists the constraints)")
    for package in packages:
        if str(package.get("source", "")).startswith("registry+") and "checksum" not in package:
            problems.append(f"Cargo.lock: package without checksum: {package.get('name')}")
    return problems, notes


def check_lock_file() -> None:
    lock = ROOT / "Cargo.lock"
    if not lock.exists():
        print("note: Cargo.lock is absent (expected until it is generated once; docs/BUILD-AND-TEST.md). CI refuses to build without it.")
        return
    problems, notes = lock_report(lock.read_text(encoding="utf-8"))
    for note in notes:
        print(f"note: {note}")
    for problem in problems:
        check(False, problem)


def check_cargo_and_toolchain() -> None:
    cargo_text = read("Cargo.toml")
    try:
        cargo = tomllib.loads(cargo_text)
    except tomllib.TOMLDecodeError as exc:
        errors.append(f"Cargo.toml: {exc}")
        return
    package = cargo.get("package", {})
    check(package.get("name") == "esp32c6-embassy-demo" and package.get("edition") == "2024", "Cargo.toml: package name or edition")
    check(package.get("version") == "0.9.0", "Cargo.toml: version must be 0.9.0")
    check(not FORBIDDEN_CRATES.search(cargo_text), "Cargo.toml: an ESP-IDF, esp32-nimble, embuild or FreeRTOS crate is a dependency")
    check(cargo.get("features", {}).get("default") == [], "Cargo.toml: default features must be empty (insecure-lab is never default)")
    check("build" not in package, "Cargo.toml: there is no build script")
    firmware = cargo.get("target", {}).get('cfg(target_os = "none")', {}).get("dependencies", {})
    check("esp-hal" in firmware and "esp-rtos" in firmware and "embassy-executor" in firmware,
          "Cargo.toml: firmware dependencies must include esp-hal, esp-rtos and embassy-executor")
    check("embassy" in (firmware.get("esp-rtos") or {}).get("features", []), "Cargo.toml: esp-rtos needs its `embassy` feature")
    for name in ("esp-hal", "esp-rtos", "esp-radio", "esp-alloc", "esp-storage"):
        check(name not in cargo.get("dependencies", {}), f"Cargo.toml: {name} must be target-gated (the library builds on the host)")
    lib_deps = set(cargo.get("dependencies", {}))
    check(lib_deps == {"embedded-storage", "aes-gcm"}, f"Cargo.toml: the library's dependencies are embedded-storage and aes-gcm, found {sorted(lib_deps)}")
    check(cargo.get("lints", {}).get("rust", {}).get("unsafe_code") == "deny", "Cargo.toml: lints.rust.unsafe_code must be deny")
    toolchain = tomllib.loads(read("rust-toolchain.toml")).get("toolchain", {})
    workflow = read(".github/workflows/build.yml")
    match = re.search(r'^\s*RUST_TOOLCHAIN: "([^"]+)"', workflow, re.M)
    check(match is not None and match.group(1) == toolchain.get("channel"), "rust-toolchain.toml and build.yml RUST_TOOLCHAIN differ")
    check("riscv32imac-unknown-none-elf" in toolchain.get("targets", []), "rust-toolchain.toml must list riscv32imac-unknown-none-elf")
    check("rust-src" not in toolchain.get("components", []), "rust-toolchain.toml: no rust-src (the target is Tier 2, no build-std)")
    config = "\n".join(l for l in read(".cargo/config.toml").splitlines() if not l.lstrip().startswith("#"))
    check("-Tlinkall.x" in config and "build-std" not in config and "RUSTC_BOOTSTRAP" not in config,
          ".cargo/config.toml: linkall.x, and no build-std / RUSTC_BOOTSTRAP")
    check_lock_file()


# The `on:` block of a workflow, however it is written: a block mapping at any indentation
# (`on:` / `  push:`), an inline list (`on: [push, pull_request]`), or a quoted key (`"on":`).
# It runs from the `on` line up to the next top-level key.
WORKFLOW_ON_BLOCK = re.compile(r"""(?ms)^["']?on["']?[ \t]*:[ \t]*(.*?)(?=^\S|\Z)""")
# DECISION (owner): the build is MANUAL. It runs only when someone starts it (`workflow_dispatch`).
# Nothing may start it automatically, so none of these triggers may appear in the `on:` block.
AUTOMATIC_TRIGGERS = ("push", "pull_request", "pull_request_target", "schedule", "workflow_run",
                      "release", "create", "delete", "repository_dispatch", "workflow_call")


def workflow_triggers(text: str) -> set[str]:
    """The trigger names that the `on:` block of a workflow defines (comments must be removed first)."""
    match = WORKFLOW_ON_BLOCK.search(text)
    block = match.group(0) if match else ""
    found = set()
    for trigger in ("workflow_dispatch", *AUTOMATIC_TRIGGERS):
        as_mapping = re.search(rf"(?m)^[ \t]+{trigger}[ \t]*:", block) is not None
        in_list = re.search(rf"\[[^\]]*\b{trigger}\b[^\]]*\]", block) is not None
        single = re.fullmatch(rf"[ \t]*{trigger}[ \t]*", match.group(1).strip()) is not None if match else False
        if as_mapping or in_list or single:
            found.add(trigger)
    return found


def check_workflow() -> None:
    text = "\n".join(l for l in read(".github/workflows/build.yml").splitlines() if not l.lstrip().startswith("#"))
    triggers = workflow_triggers(text)
    check("workflow_dispatch" in triggers,
          "build.yml: the `on:` block must define workflow_dispatch (the build is started by hand)")
    for trigger in AUTOMATIC_TRIGGERS:
        check(trigger not in triggers,
              f"build.yml: trigger '{trigger}' starts the build automatically; the build is manual only "
              "(workflow_dispatch). Remove it from the `on:` block")
    check(re.search(r"^permissions:[ \t]*\n[ \t]+contents:[ \t]*read\b", text, re.M) is not None,
          "build.yml: permissions must be contents: read")
    check("ubuntu-latest" not in text and text.count("runs-on: ubuntu-24.04") >= 4, "build.yml: pin ubuntu-24.04")
    check("cargo fw --locked" in text, "build.yml: the firmware is built with `cargo fw --locked`")
    check("sha384sum" in text, "build.yml: SHA-384 checksums")
    check("RUSTC_BOOTSTRAP" not in text and "rust-src" not in text and "build-std" not in text, "build.yml: no build-std or RUSTC_BOOTSTRAP")
    check("Forbidden dependencies" in text and "esp-idf-" in text, "build.yml: the forbidden-dependency step is missing")
    for step in re.split(r"\n[ \t]*- name:", text):
        if "cargo fw" in step:
            check("insecure-lab" not in step, "build.yml: the firmware build must not enable insecure-lab")
    check("Cargo.lock is missing" in text, "build.yml: builds must refuse to run without a committed Cargo.lock")
    check("event:" in text and "object format" in text, "build.yml: the build record names the event and the object format")


def check_hygiene() -> None:
    src_files = sorted((ROOT / "src").rglob("*.rs"))
    lib_files = [p for p in src_files if p.name != "main.rs" and "fw" not in p.parts]
    for path in src_files:
        rel = path.relative_to(ROOT).as_posix()
        raw = path.read_text(encoding="utf-8")
        code = blank_rust(raw)
        check("#[test]" not in raw and "#[cfg(test)]" not in raw, f"{rel}: tests live under tests/, not in production sources")
        if rel == "src/fw/libc_shim.rs":
            # The one allowed place (C symbols for the Mbed TLS C code): every `unsafe {` block needs a
            # `SAFETY:` comment on the line before it.
            lines = raw.splitlines()
            for number, line in enumerate(lines):
                if re.search(r"\bunsafe\s*\{", line):
                    check(number > 0 and "SAFETY:" in lines[number - 1],
                          f"{rel}:{number + 1}: an `unsafe` block without a `// SAFETY:` comment on the line before")
        else:
            check(re.search(r"\bunsafe\b", code) is None or (rel == "src/main.rs" and len(re.findall(r"\bunsafe\b", code)) == 1),
                  f"{rel}: `unsafe` is not allowed outside src/fw/libc_shim.rs (src/main.rs only allows the lint)")
        check(not re.search(r'\.unwrap\(\)|\.expect\("', code), f"{rel}: unwrap/expect in production code")
        check(not re.search(r"Box::leak|mem::forget|\bforget\(", code), f"{rel}: Box::leak / mem::forget are not allowed (REQ-RAII-004)")
        check(not re.search(r"esp_idf|freertos|nimble|esp32_nimble", code.replace("esp_bootloader_esp_idf", ""), re.I),
              f"{rel}: a FreeRTOS / ESP-IDF / NimBLE identifier is in code")
        check(not re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", raw), f"{rel}: private-key PEM armour in a source file")
    for path in lib_files:
        rel = path.relative_to(ROOT).as_posix()
        code = blank_rust(path.read_text(encoding="utf-8"))
        check("std::" not in code, f"{rel}: the library is no_std; use core:: or alloc::")
        check(not re.search(r"\b(e?println!|print!|dbg!)", code), f"{rel}: the library does not print")
    for path in (ROOT / "tests").rglob("*.rs"):
        check(not re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", path.read_text(encoding="utf-8")),
              f"{path.relative_to(ROOT).as_posix()}: private-key PEM armour in a test file")
    # Only these lines of the firmware may print outside the log facade.
    allowed_prints = ("PANIC at", "BLE pairing passkey", "Personality reset complete")
    for path in (ROOT / "src" / "fw").glob("*.rs"):
        raw = path.read_text(encoding="utf-8")
        for match in re.finditer(r'esp_println::println!\(\s*"([^"]*)', raw):
            check(any(match.group(1).startswith(a) for a in allowed_prints), f"{path.name}: unexpected println! ({match.group(1)[:30]})")
    rel = "src/lib.rs"
    lib = read(rel)
    check("#![no_std]" in lib and "#![forbid(unsafe_code)]" in lib, "src/lib.rs must be no_std and forbid unsafe_code")
    main = read("src/main.rs")
    check('cfg_attr(target_os = "none", no_std)' in main and "mod fw;" in main, "src/main.rs: firmware is gated on target_os = none")
    # RAII / vault hygiene
    config = blank_rust(read("src/config.rs"))
    check(not re.search(r"\b(password|passphrase|key_pem|private_key)\s*:\s*String\b", config), "src/config.rs: a secret field is a plain String")
    vault = blank_rust(read("src/vault.rs"))
    trait = re.search(r"pub trait KeyVault\s*\{(.*?)\n\}", vault, re.S)
    methods = set(re.findall(r"fn (\w+)", trait.group(1))) if trait else set()
    check(methods == {"kek_present", "generate_kek", "clear_kek", "seal", "open"},
          f"the KeyVault trait must offer exactly kek_present, generate_kek, clear_kek, seal, open (and no way to read the KEK): {sorted(methods)}")
    store = blank_rust(read("src/kvstore.rs"))
    check(not re.search(r"key_pass|KEY_ENT_KEY|ent_key|ent_kpass", store), "src/kvstore.rs must never store the key or its passphrase")
    persist = re.search(r"pub fn persist_config.*?\n\}", store, re.S)
    check(persist is not None and "password" in persist.group(0) and "enterprise" in persist.group(0),
          "persist_config stores the personal passphrase or the enterprise material, never both")
    hv = blank_rust(read("src/hmac_vault.rs"))
    check("impl Drop for Kek" in hv, "src/hmac_vault.rs: the KEK wrapper must scrub on drop")
    check('encrypt_in_place_detached(Nonce::from_slice(&iv), b"", ' in read("src/hmac_vault.rs"),
          "src/hmac_vault.rs: AES-GCM without associated data (suite 1 of the record)")
    # The firmware's own honesty: every adapter says what was not verified.
    for name in HONESTY_HEADERS:
        text = read(f"src/fw/{name}.rs")
        check("UNVERIFIED" in text or "Seen in" in text or "seen in" in text, f"src/fw/{name}.rs must state which API names were (not) verified")
    check("Nothing here has been compiled" in read("src/fw/mod.rs"), "src/fw/mod.rs must say that nothing was compiled or run")
    ca = read("certs/collector-ca.pem")
    check(("PLACEHOLDER" in ca) or ("BEGIN CERTIFICATE" in ca), "certs/collector-ca.pem must be a placeholder or a certificate")


def check_enterprise(nums: dict[str, int]) -> None:
    script = read("scripts/check_enterprise_credentials.py")
    limits = {
        "MAX_CERTS": "MAX_ENT_CERTIFICATES", "MIN_CERTS": "MIN_ENT_CERTIFICATES",
        "MAX_CHAIN_BYTES": "MAX_ENT_CHAIN_BYTES", "MAX_KEY_BYTES": "MAX_ENT_KEY_BYTES",
        "MAX_IDENTITY_BYTES": "MAX_IDENTITY_BYTES", "MIN_PASSPHRASE_BYTES": "MIN_KEY_PASSPHRASE_BYTES",
        "MAX_PASSPHRASE_BYTES": "MAX_KEY_PASSPHRASE_BYTES", "MIN_ITERATIONS": "MIN_PBKDF2_ITERATIONS",
        "MAX_WRITE_BYTES": "MAX_WRITE_BYTES", "MAX_ITERATIONS": "MAX_PBKDF2_ITERATIONS",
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
                   "personality reset", "R27", "R28", "R29", "R32", "R45", "chunk", "KEY-PROTECTION.md", "ATT error 156"):
        check(needle in doc, f"docs/ENTERPRISE-WIFI.md must mention '{needle}'")
    wifi = read("src/fw/wifi.rs")
    check("esp_eap_client" not in wifi, "src/fw/wifi.rs: no ESP-IDF supplicant calls")


def check_key_protection_doc() -> None:
    doc = read("docs/KEY-PROTECTION.md")
    for needle in ("ESP32-C6", "ECDSA", "P-384", "ESP-TEE", "supplicant", "hardware-resident", "hw-sealed",
                   "insecure-lab", "personality reset", "eFuse", "HMAC_UP", "KEK", "AES-256-GCM", "kek-init",
                   "ATT error", "cannot be met", "R32", "R33", "R34", "R35", "R36", "R37", "R38", "R39", "R40",
                   "UNVERIFIED", "HAT-30", "handle"):
        check(needle in doc, f"docs/KEY-PROTECTION.md must mention '{needle}'")
    sec = read("docs/SECURITY-AND-COMPLIANCE.md")
    for risk in ("R32", "R33", "R34", "R35", "R36", "R37", "R38", "R39", "R40", "R41", "R42", "R43", "R44", "R45", "R46", "R47"):
        check(re.search(rf"^\| {risk} \|", sec, re.M) is not None, f"{risk} must be defined in SECURITY-AND-COMPLIANCE.md")
    architecture = read("docs/ARCHITECTURE.md")
    check("### Resource ownership (RAII)" in architecture, "docs/ARCHITECTURE.md must have the RAII ownership section")
    check("Embassy" in architecture and "esp-rtos" in architecture, "docs/ARCHITECTURE.md must describe the Embassy runtime")


def check_cnsa_doc() -> None:
    doc = read("docs/CNSA-ALIGNMENT.md")
    for needle in ("CNSA 1.0", "CNSA 2.0", "WPA3-Enterprise", "RFC 9151", "AES-256", "SHA-384", "P-384",
                   "XTS-AES-128", "Gap register", "not a certification", "G12"):
        check(needle in doc, f"docs/CNSA-ALIGNMENT.md must mention '{needle}'")
    gap_ids = set(re.findall(r"^\| (G\d+) \|", doc, re.M))
    check(len(gap_ids) >= 12, f"docs/CNSA-ALIGNMENT.md gap register lists only {len(gap_ids)} gaps")
    sec = read("docs/SECURITY-AND-COMPLIANCE.md")
    check("CNSA-ALIGNMENT.md" in sec, "docs/SECURITY-AND-COMPLIANCE.md must link to docs/CNSA-ALIGNMENT.md")


def check_stale_documentation() -> None:
    """Documents that describe the current state must not describe a state the code no longer has. A line may
    mention a removed thing when it says so (a version up to 0.8, or 'no', 'not', 'without', 'replaces', ...)."""
    version = json.loads(read("contracts/ble-provisioning-contract.json")).get("contractVersion", "")
    for path in ("README.md", "docs/OPERATIONS.md", "docs/ENTERPRISE-WIFI.md", "docs/BLE-LAYER.md"):
        text = read(path)
        for found in re.findall(r"(?:BLE interface|ATT error codes|BLE contract|ble-provisioning-contract) \(?(?:contract )?(\d+\.\d+\.\d+)", text):
            check(found == version, f"{path}: mentions BLE contract {found} but the contract is {version}")
    stale = (r"tee-sealed", r"esp-idf-sys", r"esp-idf-hal", r"esp-idf-svc", r"esp32-nimble", r"sdkconfig", r"\bNVS\b",
             r"NimBLE", r"FreeRTOS", r"RUSTC_BOOTSTRAP", r"ble-idf", r"build-std", r"ldproxy", r"embuild", r"kek_vault",
             r"\btee\.rs", r"firmware\.rs", r"platform\.rs", r"(?<!fw/)storage\.rs", r"ble_wrapper", r"ble_idf", r"ble_common")
    excuse = re.compile(r"\b0\.[0-8]\.\d+\b|\b(no|not|without|neither|never|nor|replaces?|replaced|removed|instead of|gone|former)\b", re.I)
    current = ("README.md", "docs/ARCHITECTURE.md", "docs/SECURITY-AND-COMPLIANCE.md", "docs/ENTERPRISE-WIFI.md",
               "docs/KEY-PROTECTION.md", "docs/OPERATIONS.md", "docs/BUILD-AND-TEST.md", "docs/BLE-LAYER.md",
               "docs/CNSA-ALIGNMENT.md", "docs/STPA-ANALYSIS.md", "docs/REQUIREMENTS-TRACEABILITY.md", "SECURITY.md",
               ".github/pull_request_template.md")
    for path in current:
        for number, line in enumerate(read(path).splitlines(), 1):
            for phrase in stale:
                if re.search(phrase, line) and not excuse.search(line):
                    check(False, f"{path}:{number}: mentions '{phrase}' as if it were current: {line.strip()[:90]}")
                    break


def check_python_tools() -> None:
    # The Python twins and references must run; CI runs them too. Here: they must at least compile.
    for name in ("pbes2_reference", "vault_reference", "check_enterprise_credentials", "validate_contracts"):
        try:
            compile(read(f"scripts/{name}.py"), f"scripts/{name}.py", "exec")
        except SyntaxError as exc:
            errors.append(f"scripts/{name}.py: {exc}")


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
    source_text = "".join(path.read_text(encoding="utf-8") for path in sorted(ROOT.glob("src/**/*.rs")))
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
    check(len(hats) >= 39, f"OPERATIONS.md defines only {len(hats)} hardware acceptance tests")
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
    check(len(uca_rows) >= 74, f"STPA: expected at least 74 unsafe control actions, found {len(uca_rows)}")
    check(len(scenario_rows) >= 22, f"STPA: expected at least 22 loss scenarios, found {len(scenario_rows)}")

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
    consts, nums = rust_constants_v2("src/contract.rs")
    check_layout()
    if ble:
        check_ble(ble, consts, nums)
    if telem:
        check_telemetry(telem, consts)
    check_cargo_and_toolchain()
    check_workflow()
    check_enterprise(nums)
    check_key_protection_doc()
    check_hygiene()
    check_cnsa_doc()
    check_links()
    check_traceability()
    check_cross_references()
    check_stpa()
    check_exhaustive_matches()
    check_rust_imports()
    check_stale_documentation()
    check_python_tools()

    if errors:
        print("Validation FAILED:")
        for message in errors:
            print(f"  - {message}")
        return 1
    print("Validation passed: layout, contracts, constants, Cargo and toolchain, workflow, hygiene, CNSA documentation, "
          "traceability, STPA consistency, static Rust checks and documentation freshness.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
