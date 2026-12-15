//! The hardware under the vault: the HMAC peripheral with an eFuse key, and the hardware RNG
//! (REQ-VAULT-007). The vault logic itself is `esp32c6_embassy_demo::hmac_vault` (host-tested).
//!
//! The eFuse key must be provisioned **before** first use: a 256-bit key in one of the key blocks
//! (`BLOCK_KEY0`..`BLOCK_KEY5`), key purpose `HMAC_UP` (8), read-protected and write-protected. Burning
//! it is irreversible and is done once per board in a manufacturing step (`docs/KEY-PROTECTION.md`,
//! R-35). Without it [`EfuseHmacRoot::available`] is false and the whole vault is unavailable: the
//! key-store level is `none` and enterprise credentials are refused (fail closed).
//!
//! `esp_hal::hmac` is an `unstable` module and its HMAC is SHA-256 only (CNSA gap G12).
//!
//! Names seen in the esp-hal examples: `esp_hal::rng::Rng` (imported by the Wi-Fi example).
//! UNVERIFIED: `esp_hal::hmac::{Hmac, HmacPurpose, KeyId}` and the calls `Hmac::new`, `init`,
//! `configure`, `update`, `finalize` (written from memory of the esp-hal HMAC example, which I could not fetch
//! while writing this; not checked against it); how the key purpose and the read-protect bits are read through
//! `esp_hal::efuse` (not needed: the probe in [`EfuseHmacRoot::new`] relies on the peripheral refusing
//! a block without the `HMAC_UP` purpose); `Rng::new` and
//! `Rng::random`. The hardware RNG is a true random source only while the radio is on (it is, during
//! provisioning, which is the only time a handle is drawn).
use esp_hal::hmac::{Hmac, HmacPurpose, KeyId};
use esp_hal::rng::Rng;
use esp32c6_embassy_demo::contract::KEK_HANDLE_BYTES;
use esp32c6_embassy_demo::hmac_vault::{Entropy, RootKey};
use esp32c6_embassy_demo::vault::VaultError;

/// The eFuse key block the vault uses.
pub const HMAC_KEY_BLOCK: KeyId = KeyId::Key0;

/// The HMAC peripheral as a [`RootKey`].
pub struct EfuseHmacRoot {
    hmac: Hmac<'static>,
    ready: bool,
}

impl EfuseHmacRoot {
    /// Take the peripheral and probe the eFuse key block: the HMAC peripheral itself refuses to
    /// start when the block does not hold a key with the `HMAC_UP` purpose, so a successful probe
    /// proves the purpose and nothing else. That the key is **read-protected** cannot be seen from
    /// software; it is checked at manufacturing with `espefuse summary` (HAT-30, R-35).
    pub fn new(hmac: Hmac<'static>) -> Self {
        let mut root = Self { hmac, ready: true };
        root.ready = root.compute(PROBE_MESSAGE).is_ok();
        root
    }

    fn compute(&mut self, message: &[u8]) -> Result<[u8; 32], VaultError> {
        self.hmac.init();
        nb::block!(self.hmac.configure(HmacPurpose::ToUser, HMAC_KEY_BLOCK))
            .map_err(|_| VaultError::Unavailable)?;
        let mut remaining = message;
        while !remaining.is_empty() {
            remaining = nb::block!(self.hmac.update(remaining)).map_err(|_| VaultError::Failed)?;
        }
        let mut out = [0u8; 32];
        nb::block!(self.hmac.finalize(&mut out)).map_err(|_| VaultError::Failed)?;
        Ok(out)
    }
}

/// The message of the boot probe; its result is discarded.
const PROBE_MESSAGE: &[u8] = b"E6KV-probe-v1";

impl RootKey for EfuseHmacRoot {
    fn available(&mut self) -> bool {
        self.ready
    }

    fn derive(&mut self, message: &[u8]) -> Result<[u8; 32], VaultError> {
        if !self.ready {
            return Err(VaultError::Unavailable);
        }
        self.compute(message)
    }
}

/// The hardware RNG as an [`Entropy`].
pub struct HwEntropy {
    rng: Rng,
}

impl HwEntropy {
    #[must_use]
    pub const fn new(rng: Rng) -> Self {
        Self { rng }
    }
}

impl Entropy for HwEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), VaultError> {
        for chunk in out.chunks_mut(4) {
            let word = self.rng.random().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

/// A handle is [`KEK_HANDLE_BYTES`] long; kept here so the size is checked at compile time.
const _: () = assert!(KEK_HANDLE_BYTES == 32);
