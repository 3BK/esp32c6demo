//! Where the enterprise private key may live, and the policy that decides whether it may be
//! accepted at all (REQ-KEY-001, REQ-KEY-002, REQ-KEY-003).
//!
//! The 0.7.0 requirement was a hardware-resident P-384 key. That cannot be met on the ESP32-C6: no
//! peripheral holds or uses a P-384 key, and the Wi-Fi supplicant takes the key as a buffer
//! (`docs/KEY-PROTECTION.md`). The firmware builds what the platform *can* do and says exactly what
//! it is: the P-384 key is stored only as an AES-256-GCM ciphertext whose key-encryption key (KEK)
//! is derived on demand, inside the HMAC peripheral, from an eFuse key that software cannot read
//! ([`KeyProtection::HwSealed`]). Since 0.9.0 (Embassy, no ESP-IDF) this replaces the ESP-TEE vault of
//! 0.8.0: ESP-TEE is an ESP-IDF component and has no `esp-hal` counterpart. The key is still plain in
//! RAM while Wi-Fi runs, so that is not [`KeyProtection::HardwareResident`], which stays in the
//! ordering for a chip that could do it.
//!
//! The firmware measures which level the device really offers, compares it with what the build
//! requires, and refuses enterprise credentials when the device falls short (fail closed).
use core::fmt;

/// How well the device protects a stored private key, weakest first. The derived order is the
/// strength order, so `a >= b` means "`a` is at least as strong as `b`".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyProtection {
    /// No key store: the key would have nowhere safe to be sealed. The default for a board whose
    /// eFuse HMAC key has not been provisioned, or a build without the hardware vault.
    #[default]
    None,
    /// The key is stored only as an AES-256-GCM ciphertext. Its KEK is derived by the HMAC
    /// peripheral from an eFuse key (read-protected, purpose HMAC_UP) and a random handle; erasing the
    /// handle destroys the KEK. A flash dump reveals nothing. The key is plain in RAM while the
    /// supplicant uses it, and any code running on the device can ask the HMAC peripheral for the KEK.
    HwSealed,
    /// The private key lives in a hardware key store and is used there: it is never present in
    /// firmware-visible memory. Not available on the ESP32-C6 for P-384.
    HardwareResident,
}

impl KeyProtection {
    /// Spelling used in the contract, the documentation and the log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::HwSealed => "hw-sealed",
            Self::HardwareResident => "hardware-resident",
        }
    }

    /// Every level, weakest first.
    pub const ALL: [Self; 3] = [Self::None, Self::HwSealed, Self::HardwareResident];
}

impl fmt::Display for KeyProtection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The protection level this build demands before it accepts an enterprise private key.
///
/// | Build | Required level |
/// |-------|----------------|
/// | default | [`KeyProtection::HwSealed`] (refused on a board whose eFuse HMAC key is not provisioned) |
/// | `insecure-lab` | [`KeyProtection::None`] (lab only, never published; the vault must still work) |
#[must_use]
pub const fn required_key_protection() -> KeyProtection {
    if cfg!(feature = "insecure-lab") {
        KeyProtection::None
    } else {
        KeyProtection::HwSealed
    }
}

/// True when a device offering `available` may hold an enterprise private key in this build.
#[must_use]
pub fn key_store_allows(available: KeyProtection) -> bool {
    available >= required_key_protection()
}

/// What the firmware knows about the key store it runs on. Implemented by the platform adapter;
/// the library only needs the level.
pub trait KeyStore {
    /// The protection the store really gives (never more than it can prove).
    fn protection(&self) -> KeyProtection;
    /// Short name for logs and documentation.
    fn name(&self) -> &'static str;
}
