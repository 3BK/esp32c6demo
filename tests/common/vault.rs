//! A stand-in for the vault, for host tests.
//!
//! It keeps the contract the real vault has and the library relies on: the KEK is drawn inside, is
//! never returned (there is no getter), encrypts **once** (a second `seal` fails with `KekUsed`),
//! uses a fresh IV per encryption and authenticates on open.
//!
//! What it is **not**: AES-256-GCM. The real backend (`hmac_vault.rs`, tested in
//! `hmac_vault_flow.rs`) uses AES-256-GCM; this fake is encrypt-then-MAC with HMAC-SHA-512 (a keystream from `HMAC(kek, iv || counter)` and a tag
//! from `HMAC(kek, iv || ciphertext)`), built from the library's own `pbes2::hmac`. It is enough to
//! test the flows, tamper detection and the KEK lifecycle; it says nothing about GCM or the hardware.
#![allow(dead_code)]

use esp32c6_embassy_demo::contract::{VAULT_IV_BYTES, VAULT_KEK_BYTES, VAULT_TAG_BYTES};
use esp32c6_embassy_demo::pbes2::{HashKind, hmac};
use esp32c6_embassy_demo::secret::SecretBytes;
use esp32c6_embassy_demo::vault::{KeyVault, Sealed, VaultError};

#[derive(Default)]
pub struct FakeVault {
    kek: Option<[u8; VAULT_KEK_BYTES]>,
    used: bool,
    state: u64,
    /// `false`: every service answers `Unavailable` (no vault).
    pub unavailable: bool,
    /// Make the next `seal` return a ciphertext that does not open (a faulty vault).
    pub corrupt_next_seal: bool,
    /// Make `clear_kek` fail.
    pub fail_clear: bool,
    pub generated: u32,
    pub cleared: u32,
    pub seals: u32,
    pub opens: u32,
    /// Every IV ever produced, in order.
    pub ivs: Vec<[u8; VAULT_IV_BYTES]>,
}

impl FakeVault {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: 0x9e37_79b9_7f4a_7c15,
            ..Self::default()
        }
    }

    /// A vault whose "hardware RNG" starts from `seed`, so two vaults draw different KEKs.
    #[must_use]
    pub fn with_seed(seed: u64) -> Self {
        Self {
            state: seed | 1,
            ..Self::default()
        }
    }

    /// A vault that does not exist (no vault).
    #[must_use]
    pub fn absent() -> Self {
        Self {
            unavailable: true,
            ..Self::new()
        }
    }

    #[must_use]
    pub const fn has_kek(&self) -> bool {
        self.kek.is_some()
    }

    fn next_u64(&mut self) -> u64 {
        // xorshift64*: deterministic, so a failing test reproduces.
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_be_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    fn keystream(kek: &[u8; VAULT_KEK_BYTES], iv: &[u8], length: usize) -> Vec<u8> {
        let mut stream = Vec::with_capacity(length + 64);
        let mut counter = 0u32;
        while stream.len() < length {
            let mut message = iv.to_vec();
            message.extend_from_slice(&counter.to_be_bytes());
            stream.extend_from_slice(&hmac(HashKind::Sha512, kek, &message));
            counter += 1;
        }
        stream.truncate(length);
        stream
    }

    fn tag(kek: &[u8; VAULT_KEK_BYTES], iv: &[u8], ciphertext: &[u8]) -> [u8; VAULT_TAG_BYTES] {
        let mut message = iv.to_vec();
        message.extend_from_slice(ciphertext);
        let full = hmac(HashKind::Sha512, kek, &message);
        let mut tag = [0u8; VAULT_TAG_BYTES];
        tag.copy_from_slice(&full[..VAULT_TAG_BYTES]);
        tag
    }
}

impl KeyVault for FakeVault {
    fn kek_present(&mut self) -> Result<bool, VaultError> {
        if self.unavailable {
            return Err(VaultError::Unavailable);
        }
        Ok(self.kek.is_some())
    }

    fn generate_kek(&mut self) -> Result<(), VaultError> {
        if self.unavailable {
            return Err(VaultError::Unavailable);
        }
        if self.kek.is_some() {
            return Err(VaultError::KekExists);
        }
        let mut kek = [0u8; VAULT_KEK_BYTES];
        self.fill(&mut kek);
        self.kek = Some(kek);
        self.used = false;
        self.generated += 1;
        Ok(())
    }

    fn clear_kek(&mut self) -> Result<(), VaultError> {
        if self.fail_clear {
            return Err(VaultError::Failed);
        }
        self.kek = None;
        self.used = false;
        self.cleared += 1;
        Ok(())
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Sealed, VaultError> {
        if self.unavailable {
            return Err(VaultError::Unavailable);
        }
        let kek = self.kek.ok_or(VaultError::KekMissing)?;
        if self.used {
            return Err(VaultError::KekUsed);
        }
        self.used = true;
        self.seals += 1;
        let mut iv = [0u8; VAULT_IV_BYTES];
        self.fill(&mut iv);
        self.ivs.push(iv);
        let stream = Self::keystream(&kek, &iv, plaintext.len());
        let mut ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(stream.iter())
            .map(|(p, k)| p ^ k)
            .collect();
        let tag = Self::tag(&kek, &iv, &ciphertext);
        if self.corrupt_next_seal {
            self.corrupt_next_seal = false;
            if let Some(first) = ciphertext.first_mut() {
                *first ^= 0x01;
            }
        }
        Ok(Sealed {
            iv,
            ciphertext,
            tag,
        })
    }

    fn open(
        &mut self,
        iv: &[u8; VAULT_IV_BYTES],
        ciphertext: &[u8],
        tag: &[u8; VAULT_TAG_BYTES],
    ) -> Result<SecretBytes, VaultError> {
        if self.unavailable {
            return Err(VaultError::Unavailable);
        }
        let kek = self.kek.ok_or(VaultError::KekMissing)?;
        self.opens += 1;
        if Self::tag(&kek, iv, ciphertext) != *tag {
            return Err(VaultError::Authentication);
        }
        let stream = Self::keystream(&kek, iv, ciphertext.len());
        let plain: Vec<u8> = ciphertext
            .iter()
            .zip(stream.iter())
            .map(|(c, k)| c ^ k)
            .collect();
        Ok(SecretBytes::from_slice(&plain))
    }
}
