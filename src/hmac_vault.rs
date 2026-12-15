//! The hardware-rooted vault (REQ-VAULT-001, REQ-VAULT-002, REQ-VAULT-007): the [`KeyVault`] of the
//! Embassy firmware, which replaces the ESP-TEE vault of 0.8.0.
//!
//! ESP-TEE is a component of ESP-IDF (it runs next to a FreeRTOS application) and the bare-metal
//! `esp-hal` stack has no counterpart for it, so the key-encryption key (KEK) can no longer live in a
//! TEE. What the ESP32-C6 offers without ESP-IDF is the HMAC peripheral, which computes
//! HMAC-SHA-256 with a key burned into an eFuse block (purpose `HMAC_UP`) that software cannot
//! read. The KEK is derived from it:
//!
//! ```text
//!   handle  = 256 random bits from the hardware RNG        (public; stored next to the record)
//!   KEK     = HMAC-SHA-256(eFuse key, "E6KV-KEK-v1" || handle)
//!   record  = AES-256-GCM(KEK, fresh 96-bit IV, DER)
//! ```
//!
//! * **kek-init** draws a new handle into RAM. Nothing is written to flash.
//! * **seal** derives the KEK, encrypts once, and only then writes the handle to the *slot* (the
//!   [`HandleSlot`], a flash sector of its own). From that moment a boot can derive the KEK again.
//! * **clear** erases the slot (when there is one) and forgets the handle: without the handle the KEK
//!   cannot be derived, so the sealed record can never be opened again (crypto-erase, REQ-VAULT-006).
//! * A KEK encrypts **once**: every commit has its own handle, so even a failing random-number
//!   generator cannot make two encryptions share a key.
//!
//! The hardware pieces are traits ([`RootKey`], [`HandleSlot`], [`Entropy`]) so the logic is tested
//! on the host with doubles; the real ones are in `src/fw/vault_hw.rs`. The AEAD is the RustCrypto
//! `aes-gcm` crate (safe Rust, `no_std`).
//!
//! What this is **not**: a TEE. Any code that runs on the device can ask the HMAC peripheral for
//! the KEK (R-40 stays), the HMAC peripheral is SHA-256 only (CNSA 1.0 asks for SHA-384: gap G12), and
//! the eFuse key must be provisioned before first use (R-35).
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use alloc::vec::Vec;
use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};

use crate::contract::{KEK_DERIVATION_LABEL, KEK_HANDLE_BYTES, VAULT_IV_BYTES, VAULT_TAG_BYTES};
use crate::kvstore::crc32;
use crate::secret::{SecretBytes, scrub_slice};
use crate::vault::{KeyVault, Sealed, VaultError};

/// The key in the eFuse block, as far as the firmware can use it: it can compute, never reveal.
pub trait RootKey {
    /// True when the eFuse key is programmed, read-protected and has the HMAC purpose. False makes the
    /// whole vault unavailable (the key-store level is then `none` and enterprise credentials are
    /// refused).
    fn available(&mut self) -> bool;

    /// HMAC-SHA-256 of `message` under the eFuse key.
    ///
    /// # Errors
    /// [`VaultError::Unavailable`] or [`VaultError::Failed`].
    fn derive(&mut self, message: &[u8]) -> Result<[u8; 32], VaultError>;
}

/// Where the (public) handle of the committed KEK is kept: a flash sector of its own, so that
/// erasing it never touches the configuration.
pub trait HandleSlot {
    /// The stored handle, if there is one.
    ///
    /// # Errors
    /// [`VaultError::Failed`] when the flash cannot be read.
    fn load(&mut self) -> Result<Option<[u8; KEK_HANDLE_BYTES]>, VaultError>;

    /// Store the handle durably (verified by reading it back).
    ///
    /// # Errors
    /// [`VaultError::Failed`].
    fn store(&mut self, handle: &[u8; KEK_HANDLE_BYTES]) -> Result<(), VaultError>;

    /// Erase the slot.
    ///
    /// # Errors
    /// [`VaultError::Failed`].
    fn erase(&mut self) -> Result<(), VaultError>;
}

/// The hardware random number generator.
pub trait Entropy {
    /// Fill `out` with random bytes.
    ///
    /// # Errors
    /// [`VaultError::Failed`] when no true random source is available.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), VaultError>;
}

/// A KEK while it is in RAM: zeroed when it goes out of scope, on every path (REQ-RAII-001).
struct Kek([u8; 32]);

impl Drop for Kek {
    fn drop(&mut self) {
        scrub_slice(&mut self.0);
    }
}

/// The vault: eFuse-rooted KEK, AES-256-GCM, one encryption per KEK.
pub struct HmacVault<R, S, E> {
    root: R,
    slot: S,
    entropy: E,
    /// The handle of the KEK of this connection (not yet committed) or of the committed one.
    pending: Option<[u8; KEK_HANDLE_BYTES]>,
    used: bool,
}

impl<R: RootKey, S: HandleSlot, E: Entropy> HmacVault<R, S, E> {
    #[must_use]
    pub const fn new(root: R, slot: S, entropy: E) -> Self {
        Self {
            root,
            slot,
            entropy,
            pending: None,
            used: false,
        }
    }

    fn handle(&mut self) -> Result<Option<[u8; KEK_HANDLE_BYTES]>, VaultError> {
        match self.pending {
            Some(handle) => Ok(Some(handle)),
            None => self.slot.load(),
        }
    }

    fn derive_kek(&mut self, handle: &[u8; KEK_HANDLE_BYTES]) -> Result<Kek, VaultError> {
        let mut message = Vec::with_capacity(KEK_DERIVATION_LABEL.len() + KEK_HANDLE_BYTES);
        message.extend_from_slice(KEK_DERIVATION_LABEL);
        message.extend_from_slice(handle);
        Ok(Kek(self.root.derive(&message)?))
    }
}

impl<R: RootKey, S: HandleSlot, E: Entropy> KeyVault for HmacVault<R, S, E> {
    fn kek_present(&mut self) -> Result<bool, VaultError> {
        if !self.root.available() {
            return Err(VaultError::Unavailable);
        }
        Ok(self.handle()?.is_some())
    }

    fn generate_kek(&mut self) -> Result<(), VaultError> {
        if !self.root.available() {
            return Err(VaultError::Unavailable);
        }
        if self.handle()?.is_some() {
            return Err(VaultError::KekExists);
        }
        let mut handle = [0u8; KEK_HANDLE_BYTES];
        self.entropy.fill(&mut handle)?;
        self.pending = Some(handle);
        self.used = false;
        Ok(())
    }

    fn clear_kek(&mut self) -> Result<(), VaultError> {
        if let Some(handle) = self.pending.as_mut() {
            scrub_slice(handle);
        }
        self.pending = None;
        self.used = false;
        if !self.root.available() {
            return Ok(());
        }
        // Only touch the flash when there is something to erase: a connection that ends without a
        // commit must not cost a flash cycle.
        if self.slot.load()?.is_some() {
            self.slot.erase()?;
        }
        Ok(())
    }

    fn seal(&mut self, plaintext: &[u8]) -> Result<Sealed, VaultError> {
        if !self.root.available() {
            return Err(VaultError::Unavailable);
        }
        let handle = self.pending.ok_or(VaultError::KekMissing)?;
        if self.used {
            return Err(VaultError::KekUsed);
        }
        // Consumed whatever happens next: an IV must never be used twice under this KEK.
        self.used = true;
        let kek = self.derive_kek(&handle)?;
        let mut iv = [0u8; VAULT_IV_BYTES];
        self.entropy.fill(&mut iv)?;
        let cipher = Aes256Gcm::new_from_slice(&kek.0).map_err(|_| VaultError::Failed)?;
        let mut ciphertext = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut ciphertext)
            .map_err(|_| VaultError::Failed)?;
        let mut tag_bytes = [0u8; VAULT_TAG_BYTES];
        tag_bytes.copy_from_slice(tag.as_slice());
        // From here a boot can derive the KEK again; the caller destroys it if the commit fails.
        self.slot.store(&handle)?;
        Ok(Sealed {
            iv,
            ciphertext,
            tag: tag_bytes,
        })
    }

    fn open(
        &mut self,
        iv: &[u8; VAULT_IV_BYTES],
        ciphertext: &[u8],
        tag: &[u8; VAULT_TAG_BYTES],
    ) -> Result<SecretBytes, VaultError> {
        if !self.root.available() {
            return Err(VaultError::Unavailable);
        }
        let handle = self.handle()?.ok_or(VaultError::KekMissing)?;
        let kek = self.derive_kek(&handle)?;
        let cipher = Aes256Gcm::new_from_slice(&kek.0).map_err(|_| VaultError::Failed)?;
        // The plaintext is the private key: it lives in a buffer that is scrubbed when dropped.
        let mut plain = SecretBytes::with_capacity(ciphertext.len());
        let mut scratch = ciphertext.to_vec();
        let result = cipher.decrypt_in_place_detached(
            Nonce::from_slice(iv),
            b"",
            &mut scratch,
            Tag::from_slice(tag),
        );
        match result {
            Ok(()) => {
                let copied = plain.push_within_capacity(&scratch);
                scrub_slice(&mut scratch);
                copied.map_err(|_| VaultError::Failed)?;
                Ok(plain)
            }
            Err(_) => {
                scrub_slice(&mut scratch);
                Err(VaultError::Authentication)
            }
        }
    }
}

/// First word of the handle sector ("E6KH").
pub const SLOT_MAGIC: u32 = 0x4536_4B48;
/// Written last: a sector whose marker is not this value holds no handle (power loss while writing).
pub const SLOT_MARKER: u32 = 0x600D_C0DE;
/// magic 4 | handle 32 | CRC-32 of the handle 4 | marker 4.
pub const SLOT_BYTES: usize = 4 + KEK_HANDLE_BYTES + 4 + 4;

/// The [`HandleSlot`] on flash: one erase sector of its own (`kek_slot` in `partitions.csv`).
///
/// The handle is written first and the marker last, and read back; a sector with a bad magic, CRC or
/// marker (blank, torn, damaged) reads as "no handle". The handle is not secret (the KEK needs the
/// eFuse key too), so the sector is not scrubbed; erasing it is what destroys the KEK.
pub struct FlashHandleSlot<F: NorFlash> {
    flash: F,
    base: u32,
}

impl<F: NorFlash> FlashHandleSlot<F> {
    /// The slot at `base`, which must be aligned to an erase sector.
    ///
    /// # Errors
    /// [`VaultError::Failed`] when the flash geometry does not suit the slot.
    pub fn new(flash: F, base: u32) -> Result<Self, VaultError> {
        let suits = (base as usize) % F::ERASE_SIZE == 0
            && F::WRITE_SIZE >= 1
            && F::WRITE_SIZE <= 4
            && 4 % F::WRITE_SIZE == 0
            && SLOT_BYTES % 4 == 0;
        if suits {
            Ok(Self { flash, base })
        } else {
            Err(VaultError::Failed)
        }
    }

    /// Give the flash back.
    #[must_use]
    pub fn into_flash(self) -> F {
        self.flash
    }
}

impl<F: NorFlash> HandleSlot for FlashHandleSlot<F> {
    fn load(&mut self) -> Result<Option<[u8; KEK_HANDLE_BYTES]>, VaultError> {
        let mut raw = [0u8; SLOT_BYTES];
        self.flash
            .read(self.base, &mut raw)
            .map_err(|_| VaultError::Failed)?;
        let word = |at: usize| u32::from_be_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
        let mut handle = [0u8; KEK_HANDLE_BYTES];
        handle.copy_from_slice(&raw[4..4 + KEK_HANDLE_BYTES]);
        let valid = word(0) == SLOT_MAGIC
            && word(4 + KEK_HANDLE_BYTES) == crc32(&handle)
            && word(4 + KEK_HANDLE_BYTES + 4) == SLOT_MARKER;
        Ok(valid.then_some(handle))
    }

    fn store(&mut self, handle: &[u8; KEK_HANDLE_BYTES]) -> Result<(), VaultError> {
        self.flash
            .erase(self.base, self.base + F::ERASE_SIZE as u32)
            .map_err(|_| VaultError::Failed)?;
        let mut body = [0xFFu8; SLOT_BYTES - 4];
        body[..4].copy_from_slice(&SLOT_MAGIC.to_be_bytes());
        body[4..4 + KEK_HANDLE_BYTES].copy_from_slice(handle);
        body[4 + KEK_HANDLE_BYTES..].copy_from_slice(&crc32(handle).to_be_bytes());
        self.flash
            .write(self.base, &body)
            .map_err(|_| VaultError::Failed)?;
        self.flash
            .write(
                self.base + (SLOT_BYTES as u32) - 4,
                &SLOT_MARKER.to_be_bytes(),
            )
            .map_err(|_| VaultError::Failed)?;
        if self.load()? == Some(*handle) {
            Ok(())
        } else {
            Err(VaultError::Failed)
        }
    }

    fn erase(&mut self) -> Result<(), VaultError> {
        self.flash
            .erase(self.base, self.base + F::ERASE_SIZE as u32)
            .map_err(|_| VaultError::Failed)
    }
}
