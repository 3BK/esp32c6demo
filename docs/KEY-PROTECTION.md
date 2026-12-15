# Key protection: the enterprise private key and the hardware vault

Rewritten 2026-12-14 for 0.9.0. The requirement it answers, as refined over four requests: *the enterprise
Wi-Fi P-384 private key is stored in the device's hardware-protected key store and does not leave it*
(0.7.0), then *the key-encryption key (KEK) is drawn from a hardware RNG and kept in a protected place; the
uploaded PKCS#8 key is decrypted, converted to DER, encrypted with AES-256-GCM under that KEK and stored; at
boot the stored key is decrypted with the KEK so the unit can join Wi-Fi* (0.8.0, with ESP-TEE), then *use the
Embassy RTOS, not FreeRTOS* (0.9.0). ESP-TEE cannot be used without ESP-IDF (section 2, fact 7), so the KEK is
now derived by the HMAC peripheral from an eFuse key.

## 1. Result

**What is built:** the P-384 key is stored only as an AES-256-GCM ciphertext (the *sealed record*, section
3.3). Its KEK is `HMAC-SHA-256(eFuse key, "E6KV-KEK-v1" || handle)`, computed **inside the HMAC peripheral**;
the *handle* is 256 random bits from the hardware RNG, drawn on the `kek-init` command and stored (it is not
secret) in a flash sector of its own once the KEK has encrypted. The KEK is never returned by the vault and
never stored. The passphrase is used once, in RAM, to decrypt the uploaded file, and is never stored. A flash
dump therefore contains the certificate chain (public), a ciphertext and a handle, nothing from which the key can
be recovered without the eFuse key.

**What is not achieved, and cannot be on the ESP32-C6 (the stated 0.7.0 requirement "cannot be met"):** the key
is not *used* inside protected hardware. The Wi-Fi supplicant takes the key as a buffer, so the plain DER sits
in RAM while Wi-Fi runs and for the moment it is handed over. The level is therefore `hw-sealed`, one step
below `hardware-resident`. Everything that can read the supplicant's memory still gets the key (R33).

**What is weaker than 0.8.0:** an ESP-TEE would have kept the KEK in a separate privilege domain. The HMAC
peripheral will compute the KEK for **any code that runs on the device** (R40), and it is SHA-256 only
(CNSA gap G12). `hw-sealed` protects the flash, not a running device whose firmware has been taken over.

| | |
|---|---|
| Level of this design | `hw-sealed` (section 3.1): at rest the key is a ciphertext under a KEK that only the HMAC peripheral can compute |
| Level the platform cannot give | `hardware-resident`: a P-384 key used inside the key store (section 2) |
| Default build | requires `hw-sealed`; refuses the enterprise modes on a board without a usable eFuse HMAC key (ATT error 156) |
| Status of the hardware backend | **UNVERIFIED**: the `esp-hal` HMAC calls were written from memory, never compiled or run (section 6; HAT-30 to HAT-34) |

## 2. Why the key cannot live in hardware (still true on 2026-12-14)

| # | Fact | Consequence |
|---|------|-------------|
| 1 | The ESP32-C6 API reference lists the **HMAC** and **RSA digital signature** peripherals and no ECDSA peripheral ([API reference](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/api-reference/index.html)) | no hardware ECDSA key for any curve |
| 2 | The ECC accelerator handles **P-192 and P-256** only ([esp32h2-hal docs](https://docs.rs/esp32h2-hal/latest/esp32h2_hal/ecc/index.html), which state it is on the ESP32-C2 and ESP32-C6) | no P-384 in hardware, and it holds no key |
| 3 | The RSA digital-signature peripheral signs with an RSA key whose parameters an HMAC-derived key encrypts ([RSA_DS](https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/api-reference/peripherals/ds.html)) | RSA only |
| 4 | The HMAC peripheral computes HMAC-SHA-256 with a key in an eFuse block (purpose `HMAC_UP`) that software cannot read; `esp-hal` has an `unstable` `hmac` driver | the root of this design; SHA-256 only |
| 5 | **ESP-TEE** secure storage offers `aes256_gcm` and `ecdsa_secp256r1` on the ESP32-C6 ([TEE secure storage](https://docs.espressif.com/projects/esp-idf/en/latest/esp32c6/security/tee/tee-sec-storage.html)) | it would have held the KEK in 0.8.0 |
| 6 | The Wi-Fi supplicant takes the certificate, the key and the passphrase as **buffers**; no call accepts a key handle | the key must be in RAM while Wi-Fi runs |
| 7 | ESP-TEE runs next to a FreeRTOS application and is built by the ESP-IDF build system; I found no `esp-hal` support for it | not available in an Embassy firmware |

## 3. The design

```mermaid
sequenceDiagram
    participant C as BLE client
    participant D as Device (firmware)
    participant H as HMAC peripheral (eFuse key)
    participant F as Flash (store, handle sector)
    C->>D: write "kek-init" (enterprise_kek)
    D->>D: draw a 256-bit handle from the hardware RNG, keep it in RAM
    C->>D: SSID, mode, identity, chain, encrypted PKCS#8 PEM (chunks), passphrase, URL
    C->>D: write "commit"
    D->>D: decrypt the PEM with the passphrase (PBES2, in slices), check P-384 (and the leaf if the key carries its point)
    D->>H: KEK = HMAC(label || handle)
    D->>D: AES-256-GCM encrypt the DER, once, fresh 96-bit IV
    D->>F: store the handle (own sector, read back)
    D->>H: KEK again for the round trip, decrypt, compare
    D->>F: store identity, chain, record = header | IV | ciphertext | tag (inactive slot, read back, marker last)
    Note over D: passphrase, PEM, DER and KEK are scrubbed
    D->>H: at every boot: KEK from the stored handle, decrypt the record
```

### 3.1 The levels and the gate

`keystore.rs` defines the levels `none` < `hw-sealed` < `hardware-resident` and the policy: the default build
requires `hw-sealed`; `insecure-lab` requires `none` (the vault must still work: there is **no software
fallback**). At boot the firmware measures the level: `hw-sealed` when the vault answered its probe, otherwise
`none`; it never reports `hardware-resident` for a P-384 key (R34). Below the required level the first
enterprise write (mode, `kek-init`, identity, chain, key, key passphrase) is refused with **ATT error 156** and
nothing is staged, not even in RAM; a committed enterprise configuration found at boot on a device below the
level, or whose sealed key does not open, is `fault`.

### 3.2 The KEK: source, lifetime, destruction

* **Source:** the *handle* is drawn from the hardware RNG (a true random source while Bluetooth or Wi-Fi is on,
  which holds during provisioning); the KEK is derived by the HMAC peripheral. Nothing in the firmware can
  read the eFuse key.
* **Lifetime:** `kek-init` makes the handle in RAM; the KEK encrypts **exactly once** (a second `seal` fails
  with `KekUsed`); the handle is written to flash only when the KEK has encrypted, so a connection that ends
  without a commit costs no flash cycle; every commit has its own handle, so even a failing RNG cannot make two
  encryptions share a key.
* **Destruction:** erasing the handle sector (or forgetting the RAM handle) makes the KEK underivable: the sealed
  record can never be opened again (crypto-erase). The connection's end, a failed commit after the KEK was used,
  a stale handle found at boot, and the personality reset all destroy it. The committed handle stays for the life
  of the personality.

### 3.3 The record

`magic E6KV (4) | version (1) | suite (1; 1 = AES-256-GCM, 96-bit IV, no associated data) | IV (12) | ciphertext
length (2) | ciphertext | tag (16)`; plaintext `version (1) | DER length (2) | PKCS#8 DER`. Stored under the key
`ent_sealed` of the configuration store. The AEAD is the RustCrypto `aes-gcm` crate; its wiring is checked by
`scripts/vault_reference.py` (the `cryptography` package) in `tests/hmac_vault_flow.rs`.

### 3.4 What the commit checks, and what it cannot

At the commit the device decrypts the uploaded key in software (PBES2: PBKDF2-HMAC-SHA-384 or -512, 1 000 to
20 000 iterations, AES-256-CBC) **in slices with a yield between them** (REQ-EMB-001), so the Embassy executor
is never blocked: it refuses a wrong passphrase (ATT 154), a key that is not EC P-384 (152), a key whose embedded
public point is not the leaf certificate's (159), and one whose vault round trip differs (158). It cannot check
that a key *without* an embedded public point belongs to the leaf certificate (OpenSSL 3 writes none);
`scripts/check_enterprise_credentials.py` does that off the device (R27).

## 4. What this protects and what it does not

| Protects | Does not protect |
|----------|------------------|
| a flash dump (the record is a ciphertext; the KEK needs the eFuse key) | code running on the device: it can ask the HMAC peripheral for the KEK (R40) |
| the key after a personality reset (the handle is gone) | the key in RAM while Wi-Fi runs (R33) |
| the key against a wrong or stale KEK (authenticated encryption, one encryption per KEK) | a board whose eFuse key is not read-protected (the firmware cannot see that; HAT-30, R35) |
| the passphrase (never stored) | a debugger on a board with JTAG enabled (R36) |

## 5. Where the key is in memory

| Where | When | Owner | Cleared |
|-------|------|-------|---------|
| the chunks of the uploaded PEM | while staging | `SecretString` | at the commit, by a lost connection, by a reset |
| the PBKDF2 state | during the commit | `Pbkdf2Block` | dropped when the commit ends or is abandoned |
| the plain DER | during the commit and every Wi-Fi session start | `SecretBytes` | when the driver has its own copy |
| the DER in the radio driver | while Wi-Fi runs | the driver | **not scrubbable** (R33); the chip restarts at every reset |
| the KEK | during `seal` and `open` | `Kek` | at the end of the call, on every path |

With `panic = "abort"` no `Drop` runs on a panic; the panic handler resets the chip, and RAM is not guaranteed to
be cleared by a reset (R43).

## 6. Building the hardware vault (everything here is UNVERIFIED)

1. **Burn the eFuse key, once per board, in a manufacturing step.** A 256-bit key in a key block (the firmware
   uses `KeyId::Key0`), purpose `HMAC_UP` (8), **read-protected and write-protected**. This is irreversible and
   uses one of six key blocks for good; a personality reset does not recover it and does not need a new one
   (R35). Verify with `espefuse summary` (HAT-30). The firmware can check the purpose (the peripheral refuses a
   block without it) but **not the read protection**.
2. Close JTAG and the ROM download mode as the hardening checklist says; `hw-sealed` assumes it (R36).
3. Check `src/fw/vault_hw.rs` against the `esp-hal` release in use: `Hmac::new`, `init`, `configure`, `update`,
   `finalize` were written from memory (R39).
4. Run HAT-30 to HAT-34.

Without step 1 the vault probe fails, the level is `none`, and the default build refuses enterprise Wi-Fi.

## 7. Personality reset

Hold the BOOT button (GPIO9) for 10 s while the firmware runs. The reset asks a commit in progress to stop,
takes the locks, **destroys the KEK first** (erases the handle sector), then erases the configuration store,
wipes the in-memory state, asks the Wi-Fi task to leave the access point, waits for the button to be released
and restarts. It succeeds on a device without a usable vault. A record whose handle is gone can never be opened
again.

## 8. Options and the decisions that are yours

| Option | Effect | Who decides |
|--------|--------|-------------|
| Accept `hw-sealed` as built | enterprise Wi-Fi with the weaker vault of section 1 | the device owner |
| Use a chip or module with a real TEE or secure element | a different design; not available on the ESP32-C6 under Embassy | procurement |
| Keep ESP-IDF and ESP-TEE | would meet the 0.8.0 design and contradicts the Embassy requirement | the owner of the requirement |
| Flash encryption and secure boot | protect the personal passphrase and the images; XTS-AES-128 only (G7); irreversible | operations |

## 9. What is not verified

Everything in `src/fw/`. The library logic of the vault, the store and the stepped commit is tested on the host
against test doubles; the doubles say nothing about the peripheral. R39, R46.

## 10. Naming

`none`, `hw-sealed`, `hardware-resident` are the level names in the contract and the code. "Sealed" means the
key is stored only as a ciphertext under a KEK that is not stored. The word "TEE" is not used for this vault.

## 11. Risks introduced or changed by this design

R32 (the 0.7.0 requirement is not met), R33 (key in RAM), R34 (level measured by a probe), R35 (the eFuse key must
be burned), R36 (JTAG and download mode), R37 (hand-written PBES2), R38 (slice duration unmeasured), R39 (the
hardware backend is unverified), R40 (any code can ask the HMAC peripheral), R42 (flash operations stall the
CPU), R43 (RAM after a panic), R47 (SHA-256 only; read protection not checkable). They are defined in
[SECURITY-AND-COMPLIANCE.md](SECURITY-AND-COMPLIANCE.md#residual-risk-register).
