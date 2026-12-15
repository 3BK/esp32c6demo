#!/usr/bin/env python3
"""Independent reference for the hardware-rooted vault (src/hmac_vault.rs, REQ-VAULT-007).

The Rust cannot be compiled where this package was written, so the *wiring* of the vault (what is fed
to the root key, how the KEK is cut, which AEAD, which nonce, no associated data) is checked against
this script, which uses only `hmac`, `hashlib` and the `cryptography` package. The known answers in
tests/hmac_vault_flow.rs were produced by running it; run it again to repeat them:

    python3 scripts/vault_reference.py            # prints the known answers and self-checks
    python3 scripts/vault_reference.py --emit-rust  # prints them as Rust constants

The test double of the root key (tests/hmac_vault_flow.rs, SoftRoot) is HMAC-SHA-512 truncated to 32
bytes, built from the library's own `pbes2::hmac`: it stands in for the hardware HMAC-SHA-256 of the
HMAC peripheral, whose key nobody can read. Only the derivation *inputs* are under test, not the
hash.
"""
import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

LABEL = b"E6KV-KEK-v1"          # contract::KEK_DERIVATION_LABEL
ROOT_KEY = bytes([0x42]) * 32   # tests: SoftRoot
HANDLE = bytes([0x11]) * 32     # contract::KEK_HANDLE_BYTES
NONCE = bytes([0x22]) * 12      # contract::VAULT_IV_BYTES
PLAINTEXT = b"synthetic key bytes for the vault known-answer test"


def soft_root_derive(message: bytes) -> bytes:
    """tests/hmac_vault_flow.rs::SoftRoot: HMAC-SHA-512 under the root key, first 32 bytes."""
    return hmac.new(ROOT_KEY, message, hashlib.sha512).digest()[:32]


def vectors():
    kek = soft_root_derive(LABEL + HANDLE)
    sealed = AESGCM(kek).encrypt(NONCE, PLAINTEXT, None)  # ciphertext || 16-byte tag, no AAD
    return kek, sealed[:-16], sealed[-16:]


def main() -> int:
    kek, ciphertext, tag = vectors()
    # Self-checks: it opens, and every changed input breaks it.
    assert AESGCM(kek).decrypt(NONCE, ciphertext + tag, None) == PLAINTEXT
    other_kek = soft_root_derive(LABEL + bytes([0x12]) + HANDLE[1:])
    assert other_kek != kek
    try:
        AESGCM(other_kek).decrypt(NONCE, ciphertext + tag, None)
    except Exception:
        pass
    else:
        raise SystemExit("a different handle must not open the record")
    if "--emit-rust" in sys.argv:
        print(f'pub const KAT_KEK_HEX: &str = "{kek.hex()}";')
        print(f'pub const KAT_CIPHERTEXT_HEX: &str = "{ciphertext.hex()}";')
        print(f'pub const KAT_TAG_HEX: &str = "{tag.hex()}";')
    else:
        print("kek        ", kek.hex())
        print("ciphertext ", ciphertext.hex())
        print("tag        ", tag.hex())
        print("vault reference: self-checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
