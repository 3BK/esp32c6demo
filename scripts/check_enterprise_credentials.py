#!/usr/bin/env python3
"""Pre-flight check of the enterprise (EAP-TLS) credentials, to run BEFORE the one-time BLE upload.

The device is write-once: after the commit, a wrong value can only be fixed with a personality reset.
Since 0.8.0 the device decrypts the key at the commit, so it now refuses a wrong passphrase itself, and
it matches the key to the leaf certificate when the key carries its public point. It still cannot do the
second check for a key WITHOUT an embedded public point, and OpenSSL 3 writes none: for those keys this
script is the only place the match is checked (it does the real elliptic-curve comparison). It also
applies, rule for rule, the checks the firmware makes (src/enterprise.rs, src/pem.rs, src/der.rs), so
"PASS" here means the device will accept the upload.

Exit status: 0 when everything passes, 1 otherwise. The key and the passphrase are never printed.
Needs the cryptography package for the cryptographic checks (pip install cryptography);
without it only the structural checks run and the result can be at best "PARTIAL".

How to produce the inputs (OpenSSL 3):

    openssl pkcs8 -topk8 -in leaf.key -out key.p8.pem -v2 aes-256-cbc -v2prf hmacWithSHA384 -iter 10000
"""

from __future__ import annotations

import argparse
import datetime
import getpass
import os
import sys
from pathlib import Path

# Limits: keep in step with src/contract.rs (scripts/validate_contracts.py checks the numbers).
MAX_CERTS = 6
MIN_CERTS = 2
MAX_CHAIN_BYTES = 6144
MAX_KEY_BYTES = 2048
MAX_IDENTITY_BYTES = 64
MIN_PASSPHRASE_BYTES = 8
MAX_PASSPHRASE_BYTES = 128
MIN_ITERATIONS = 1000
# The device decrypts the key in software at the commit (src/contract.rs MAX_PBKDF2_ITERATIONS).
MAX_ITERATIONS = 20000
MAX_WRITE_BYTES = 512
MAX_LINE = 128

OID = {
    "ec_public_key": bytes.fromhex("2a8648ce3d0201"),
    "secp384r1": bytes.fromhex("2b81040022"),
    "ecdsa_sha384": bytes.fromhex("2a8648ce3d040303"),
    "pbes2": bytes.fromhex("2a864886f70d01050d"),
    "pbkdf2": bytes.fromhex("2a864886f70d01050c"),
    "aes256_cbc": bytes.fromhex("60864801650304012a"),
    "hmac": {
        bytes.fromhex("2a864886f70d0207"): "sha1",
        bytes.fromhex("2a864886f70d0208"): "sha224",
        bytes.fromhex("2a864886f70d0209"): "sha256",
        bytes.fromhex("2a864886f70d020a"): "sha384",
        bytes.fromhex("2a864886f70d020b"): "sha512",
    },
}


class PemError(Exception):
    pass


# --- The device's PEM, base64 and DER rules (port of src/pem.rs and src/der.rs) -------------------

def normalize_pem(raw: str) -> str:
    lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    return "".join(line.strip() + "\n" for line in lines if line.strip())


def _b64_value(c: int) -> int | None:
    if 65 <= c <= 90:
        return c - 65
    if 97 <= c <= 122:
        return c - 97 + 26
    if 48 <= c <= 57:
        return c - 48 + 52
    return {43: 62, 47: 63}.get(c)


def base64_decode(text: str) -> bytes:
    data = text.encode()
    if not data or len(data) % 4:
        raise PemError("base64")
    out = bytearray()
    groups = len(data) // 4
    for index in range(groups):
        group = data[index * 4:index * 4 + 4]
        padding = 0
        if index + 1 == groups:
            for c in reversed(group):
                if c != 61:
                    break
                padding += 1
        if padding > 2:
            raise PemError("base64")
        accumulator = 0
        for position, c in enumerate(group):
            if position >= 4 - padding:
                value = 0
            else:
                value = _b64_value(c)
                if value is None:
                    raise PemError("base64")
            accumulator = (accumulator << 6) | value
        if (padding == 1 and (accumulator >> 6) & 0x3) or (padding == 2 and (accumulator >> 12) & 0xF):
            raise PemError("base64")
        out += accumulator.to_bytes(3, "big")[:3 - padding]
    return bytes(out)


def parse_blocks(pem: str, max_blocks: int) -> list[tuple[str, bytes]]:
    blocks: list[tuple[str, bytes]] = []
    lines = iter(pem.split("\n"))
    for line in lines:
        line = line.strip()
        if not line:
            continue
        if not (line.startswith("-----BEGIN ") and line.endswith("-----")):
            raise PemError("armor")
        label = line[len("-----BEGIN "):-len("-----")]
        if not label or label != label.strip() or not all(c.isupper() or c == " " for c in label):
            raise PemError("label")
        body, closed = "", False
        for body_line in lines:
            body_line = body_line.strip()
            if body_line.startswith("-----END ") and body_line.endswith("-----"):
                if body_line[len("-----END "):-len("-----")] != label:
                    raise PemError("armor")
                closed = True
                break
            if body_line.startswith("-----") or len(body_line) > MAX_LINE:
                raise PemError("armor")
            body += body_line
        if not closed:
            raise PemError("armor")
        blocks.append((label, base64_decode(body)))
        if len(blocks) > max_blocks:
            raise PemError("too-many")
    if not blocks:
        raise PemError("empty")
    return blocks


def _tlv(data: bytes):
    if len(data) < 2 or data[0] & 0x1F == 0x1F:
        return None
    first, rest = data[1], data[2:]
    if first < 0x80:
        length = first
    else:
        count = first & 0x7F
        if count == 0 or count > 3 or len(rest) < count:
            return None
        length_bytes, rest = rest[:count], rest[count:]
        if count > 1 and length_bytes[0] == 0:
            return None
        length = int.from_bytes(length_bytes, "big")
        if length < 0x80:
            return None
    if len(rest) < length:
        return None
    return data[0], rest[:length], rest[length:]


class _Reader:
    def __init__(self, data: bytes):
        self.rest = data

    def next(self):
        if not self.rest:
            return None
        parsed = _tlv(self.rest)
        if parsed is None:
            return None
        self.rest = parsed[2]
        return parsed[0], parsed[1]

    def expect(self, tag: int):
        item = self.next()
        return item if item and item[0] == tag else None

    def empty(self) -> bool:
        return not self.rest


def summarize_certificate(der: bytes):
    parsed = _tlv(der)
    if not parsed or parsed[2] or parsed[0] != 0x30:
        return None
    outer = _Reader(parsed[1])
    tbs, outer_alg, signature = outer.expect(0x30), outer.expect(0x30), outer.expect(0x03)
    if not (tbs and outer_alg and signature) or not outer.empty():
        return None
    fields = _Reader(tbs[1])
    first = fields.next()
    if not first:
        return None
    if first[0] == 0xA0:
        if not fields.expect(0x02):
            return None
    elif first[0] != 0x02:
        return None
    inner_alg, issuer, validity, subject, spki = (fields.expect(0x30) for _ in range(5))
    if not all((inner_alg, issuer, validity, subject, spki)) or inner_alg[1] != outer_alg[1]:
        return None
    sig_oid = _Reader(outer_alg[1]).expect(0x06)
    if not sig_oid:
        return None
    spki_fields = _Reader(spki[1])
    key_alg, key_bits = spki_fields.expect(0x30), spki_fields.expect(0x03)
    if not key_alg or not key_bits or not spki_fields.empty():
        return None
    key_parameters = _Reader(key_alg[1])
    key_oid = key_parameters.expect(0x06)
    if not key_oid:
        return None
    if key_oid[1] == OID["ec_public_key"]:
        curve = key_parameters.next()
        key = "ec-p384" if curve and curve[0] == 0x06 and curve[1] == OID["secp384r1"] else "ec-other"
    else:
        key = "other"
    return {
        "key": key,
        "signature": "ecdsa-sha384" if sig_oid[1] == OID["ecdsa_sha384"] else "other",
        "issuer": issuer[1],
        "subject": subject[1],
    }


def _small_uint(raw: bytes):
    if len(raw) > 1 and raw[0] == 0:
        raw = raw[1:]
    if not raw or len(raw) > 4 or raw[0] & 0x80:
        return None
    return int.from_bytes(raw, "big")


def summarize_encrypted_pkcs8(der: bytes):
    parsed = _tlv(der)
    if not parsed or parsed[2] or parsed[0] != 0x30:
        return None
    fields = _Reader(parsed[1])
    algorithm, data = fields.expect(0x30), fields.expect(0x04)
    if not algorithm or not data or not fields.empty() or not data[1]:
        return None
    scheme = _Reader(algorithm[1])
    scheme_oid = scheme.expect(0x06)
    if not scheme_oid:
        return None
    if scheme_oid[1] != OID["pbes2"]:
        return {"pbes2": False}
    parameters = scheme.expect(0x30)
    if not parameters or not scheme.empty():
        return None
    pbes2 = _Reader(parameters[1])
    kdf, cipher = pbes2.expect(0x30), pbes2.expect(0x30)
    if not kdf or not cipher or not pbes2.empty():
        return None
    kdf_fields = _Reader(kdf[1])
    kdf_oid = kdf_fields.expect(0x06)
    if not kdf_oid:
        return None
    if kdf_oid[1] != OID["pbkdf2"]:
        return {"pbes2": True, "pbkdf2": False}
    kdf_parameters = kdf_fields.expect(0x30)
    if not kdf_parameters:
        return None
    pbkdf2 = _Reader(kdf_parameters[1])
    salt = pbkdf2.next()
    if not salt or salt[0] != 0x04:
        return None
    iteration_item = pbkdf2.expect(0x02)
    iterations = _small_uint(iteration_item[1]) if iteration_item else None
    if iterations is None:
        return None
    prf = "sha1"
    item = pbkdf2.next()
    if item and item[0] == 0x02:
        item = pbkdf2.next()
    if item:
        if item[0] != 0x30:
            return None
        prf_oid = _Reader(item[1]).expect(0x06)
        if not prf_oid:
            return None
        prf = OID["hmac"].get(prf_oid[1], "other")
    if not pbkdf2.empty():
        return None
    cipher_oid = _Reader(cipher[1]).expect(0x06)
    if not cipher_oid:
        return None
    return {
        "pbes2": True,
        "pbkdf2": True,
        "prf": prf,
        "iterations": iterations,
        "cipher": "aes-256-cbc" if cipher_oid[1] == OID["aes256_cbc"] else "other",
    }


def device_checks_chain(pem: str) -> list[tuple[str, str]]:
    """Returns (verdict, message) pairs; a verdict is PASS or FAIL."""
    out: list[tuple[str, str]] = []
    if len(pem.encode()) > MAX_CHAIN_BYTES:
        return [("FAIL", f"chain is {len(pem.encode())} bytes, the device accepts at most {MAX_CHAIN_BYTES}")]
    try:
        blocks = parse_blocks(pem, MAX_CERTS)
    except PemError as error:
        message = "more than 6 certificates" if str(error) == "too-many" else f"not plain PEM ({error})"
        return [("FAIL", f"chain: {message}")]
    if any(label != "CERTIFICATE" for label, _ in blocks):
        return [("FAIL", "chain: every block must be a CERTIFICATE")]
    if len(blocks) < MIN_CERTS:
        return [("FAIL", "chain: needs the leaf and at least one issuing CA (the trust anchor)")]
    summaries = []
    for index, (_, der) in enumerate(blocks):
        summary = summarize_certificate(der)
        if summary is None:
            return [("FAIL", f"chain: certificate {index + 1} is not well-formed DER")]
        summaries.append(summary)
    for index, summary in enumerate(summaries):
        if summary["key"] != "ec-p384":
            out.append(("FAIL", f"chain: certificate {index + 1} does not carry an EC P-384 key"))
        if summary["signature"] != "ecdsa-sha384":
            out.append(("FAIL", f"chain: certificate {index + 1} is not signed with ECDSA/SHA-384"))
    for index, (a, b) in enumerate(zip(summaries, summaries[1:])):
        if a["issuer"] != b["subject"]:
            out.append(("FAIL", f"chain: certificate {index + 1} was not issued by certificate {index + 2} (order must be leaf first)"))
    if not out:
        out.append(("PASS", f"chain: {len(blocks)} certificates, all EC P-384 / ECDSA-SHA-384, correctly ordered"))
    return out


def device_checks_key(pem: str) -> list[tuple[str, str]]:
    if len(pem.encode()) > MAX_KEY_BYTES:
        return [("FAIL", f"key is {len(pem.encode())} bytes, the device accepts at most {MAX_KEY_BYTES}")]
    try:
        blocks = parse_blocks(pem, 1)
    except PemError:
        return [("FAIL", "key: must be exactly one PEM block (legacy 'Proc-Type' encrypted PEM is not accepted)")]
    label, der = blocks[0]
    if label != "ENCRYPTED PRIVATE KEY":
        return [("FAIL", "key: the block must be an ENCRYPTED PRIVATE KEY (PKCS#8), not an unencrypted or legacy key")]
    summary = summarize_encrypted_pkcs8(der)
    if summary is None:
        return [("FAIL", "key: not a well-formed PKCS#8 EncryptedPrivateKeyInfo")]
    if not summary.get("pbes2") or not summary.get("pbkdf2"):
        return [("FAIL", "key: protection must be PBES2 with PBKDF2")]
    problems = []
    if summary["cipher"] != "aes-256-cbc":
        problems.append("the cipher must be AES-256-CBC")
    if summary["prf"] not in ("sha384", "sha512"):
        problems.append(f"the PBKDF2 PRF must be HMAC-SHA-384 or -512 (it is {summary['prf']})")
    if summary["iterations"] < MIN_ITERATIONS:
        problems.append(f"PBKDF2 needs at least {MIN_ITERATIONS} iterations (it has {summary['iterations']})")
    if summary["iterations"] > MAX_ITERATIONS:
        problems.append(f"PBKDF2 may use at most {MAX_ITERATIONS} iterations because the device decrypts the key in "
                        f"software at the commit (it has {summary['iterations']}); re-encrypt with -iter 10000")
    if problems:
        return [("FAIL", "key: " + "; ".join(problems))]
    return [("PASS", f"key: PKCS#8, PBES2/PBKDF2-{summary['prf'].upper()} ({summary['iterations']} iterations), AES-256-CBC")]


def check_identity(identity: str) -> tuple[str, str]:
    ok = 1 <= len(identity.encode()) <= MAX_IDENTITY_BYTES and all(0x21 <= b <= 0x7E for b in identity.encode())
    return ("PASS", "identity: ok") if ok else ("FAIL", f"identity: 1-{MAX_IDENTITY_BYTES} printable ASCII characters, no spaces")


def check_passphrase(passphrase: str) -> tuple[str, str]:
    raw = passphrase.encode()
    ok = MIN_PASSPHRASE_BYTES <= len(raw) <= MAX_PASSPHRASE_BYTES and all(0x20 <= b <= 0x7E for b in raw)
    return ("PASS", "passphrase: length and characters are acceptable to the device") if ok else (
        "FAIL", f"passphrase: {MIN_PASSPHRASE_BYTES}-{MAX_PASSPHRASE_BYTES} printable ASCII characters")


# --- What the device cannot check (needs the `cryptography` package) --------------------------------

def crypto_checks(chain_pem: str, key_pem: str, passphrase: str) -> list[tuple[str, str]]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    out: list[tuple[str, str]] = []
    try:
        certificates = x509.load_pem_x509_certificates(chain_pem.encode())
    except ValueError as error:
        return [("FAIL", f"crypto: cannot load the chain: {error}")]
    # Every certificate must have been issued by the next one: a real signature check, not a name match.
    for index, (certificate, issuer) in enumerate(zip(certificates, certificates[1:])):
        try:
            certificate.verify_directly_issued_by(issuer)
        except Exception as error:  # noqa: BLE001 - any failure is a failure of the chain
            out.append(("FAIL", f"crypto: certificate {index + 1} is not validly signed by certificate {index + 2} ({type(error).__name__})"))
    if not out:
        out.append(("PASS", "crypto: every certificate verifies against the next one"))

    now = datetime.datetime.now(datetime.timezone.utc)
    for index, certificate in enumerate(certificates):
        if certificate.not_valid_before_utc > now:
            out.append(("FAIL", f"crypto: certificate {index + 1} is not yet valid (until {certificate.not_valid_before_utc:%Y-%m-%d})"))
        elif certificate.not_valid_after_utc < now:
            out.append(("FAIL", f"crypto: certificate {index + 1} has expired ({certificate.not_valid_after_utc:%Y-%m-%d})"))
    if all(v == "PASS" for v, m in out if m.startswith("crypto: certificate") or m.startswith("crypto: every")):
        out.append(("PASS", "crypto: all certificates are within their validity period today"))

    try:
        private_key = serialization.load_pem_private_key(key_pem.encode(), password=passphrase.encode())
    except (ValueError, TypeError) as error:
        return out + [("FAIL", f"crypto: the key could not be decrypted with this passphrase ({type(error).__name__})")]
    if not isinstance(private_key, ec.EllipticCurvePrivateKey) or private_key.curve.name != "secp384r1":
        return out + [("FAIL", "crypto: the private key is not an EC P-384 key")]
    out.append(("PASS", "crypto: the passphrase decrypts the key and it is an EC P-384 key"))
    leaf_numbers = certificates[0].public_key().public_numbers()
    if private_key.public_key().public_numbers() == leaf_numbers:
        out.append(("PASS", "crypto: the key belongs to the first (leaf) certificate"))
    else:
        out.append(("FAIL", "crypto: the key does NOT belong to the first certificate"))
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--chain", required=True, type=Path, help="PEM file: leaf first, then the issuing CAs")
    parser.add_argument("--key", required=True, type=Path, help="PEM file: PKCS#8 ENCRYPTED PRIVATE KEY")
    parser.add_argument("--identity", help="the EAP identity to be written (checked against the device rules)")
    parser.add_argument("--chunk-size", type=int, default=200, help="BLE write size used to report the number of writes")
    args = parser.parse_args()
    if not 1 <= args.chunk_size <= MAX_WRITE_BYTES:
        parser.error(f"--chunk-size must be between 1 and {MAX_WRITE_BYTES}")

    chain_pem = normalize_pem(args.chain.read_text(encoding="utf-8", errors="strict"))
    key_pem = normalize_pem(args.key.read_text(encoding="utf-8", errors="strict"))
    passphrase = os.environ.get("KEY_PASSPHRASE")
    if passphrase is None:
        passphrase = getpass.getpass("Key passphrase (not echoed): ")

    results = device_checks_chain(chain_pem) + device_checks_key(key_pem) + [check_passphrase(passphrase)]
    if args.identity is not None:
        results.append(check_identity(args.identity))
    cryptography_available = True
    try:
        import cryptography  # noqa: F401
    except ImportError:
        cryptography_available = False
    structural_ok = all(verdict == "PASS" for verdict, _ in results)
    if cryptography_available and structural_ok:
        results += crypto_checks(chain_pem, key_pem, passphrase)
    elif not cryptography_available:
        results.append(("WARN", "crypto: the `cryptography` package is not installed; the passphrase and the key/certificate match were NOT checked"))

    for verdict, message in results:
        print(f"{verdict:4}  {message}")
    chain_writes = -(-len(chain_pem.encode()) // args.chunk_size)
    key_writes = -(-len(key_pem.encode()) // args.chunk_size)
    print(f"\nUpload: the chain is {len(chain_pem.encode())} bytes ({chain_writes} writes of at most {args.chunk_size}); "
          f"the key is {len(key_pem.encode())} bytes ({key_writes} writes).")

    failed = any(verdict == "FAIL" for verdict, _ in results)
    unchecked = any(verdict == "WARN" for verdict, _ in results)
    if failed:
        print("\nRESULT: FAIL - do not upload these files.")
        return 1
    if unchecked:
        print("\nRESULT: PARTIAL - the device will accept the files, but the key was not matched to the certificate.")
        return 1
    print("\nRESULT: PASS - the device will accept these files and the key matches the leaf certificate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
