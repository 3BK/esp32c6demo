//! The configuration store (REQ-STORE-001 to REQ-STORE-004): the committed configuration in two flash
//! slots, written like a journal, over the `embedded-storage` [`NorFlash`] traits.
//!
//! It replaces the ESP-IDF NVS partition of 0.8.0. NVS is a C library inside ESP-IDF; the Embassy
//! firmware has none of it. This store is small enough to be understood and tested in full on the
//! host (against the RAM flash in `tests/common/flash.rs`, which also injects power loss).
//!
//! ```text
//!   slot A (8 KiB)   magic | sequence | length | CRC-32 | VALID MARKER | payload (TLV entries)
//!   slot B (8 KiB)   the same
//! ```
//!
//! * A commit builds the new image in RAM ([`ImageStage`], written through the
//!   [`Transaction`](crate::txn::Transaction) of REQ-RAII-003), writes it to the slot that is **not** in
//!   use with the valid marker left blank, reads it back and compares it
//!   ([`ConfigStore::write_inactive`]), checks it again through the same path a boot uses
//!   ([`persist_config`]), and only then writes the marker ([`ConfigStore::activate`]). A power cut at
//!   any point leaves the previous configuration intact, or an unmarked slot that is ignored.
//! * A boot uses the valid slot with the higher sequence number; a slot whose CRC does not match is
//!   ignored, so a torn write can never be read as a configuration.
//! * The payload holds only what [`DeviceConfig`] holds: for an enterprise mode that is the identity,
//!   the chain and the sealed record, never the key or its passphrase (REQ-VAULT-003). A personal
//!   passphrase is plaintext flash unless flash encryption is on (R-2).
//!
//! Every buffer that can hold a secret is a [`SecretBuf`] / [`SecretBytes`], scrubbed on drop.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt;

use embedded_storage::nor_flash::{NorFlash, ReadNorFlash};

use crate::config::{DeviceConfig, Provisioning, StoredValues, stored_values_match};
use crate::contract::{
    KEY_ENT_CHAIN, KEY_ENT_SEALED, KEY_PROV_DONE, KEY_TELEMETRY_URL, KEY_WIFI_IDENTITY,
    KEY_WIFI_MODE, KEY_WIFI_PASS, KEY_WIFI_SSID, PROV_DONE_VALUE, STORE_HEADER_BYTES, STORE_MAGIC,
    STORE_MAX_PAYLOAD_BYTES, STORE_REGION_BYTES, STORE_SLOT_BYTES, STORE_VALID_MARKER,
};
use crate::keystore::KeyProtection;
use crate::secret::{SecretBuf, SecretBytes, scrub_bytes};
use crate::txn::{KeyValueStore, Transaction};

/// Why the store could not do what was asked. Never contains a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The flash driver reported an error (the detail is not kept).
    Flash,
    /// The flash does not have the geometry the store needs (4 KiB sectors, 4-byte writes).
    Geometry,
    /// A key that is not part of the configuration.
    UnknownKey,
    /// The image does not fit a slot.
    TooLarge,
    /// What was read back is not what was written.
    ReadBackMismatch,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Flash => "the flash driver reported an error",
            Self::Geometry => "the flash geometry does not suit the configuration store",
            Self::UnknownKey => "not a key of the configuration",
            Self::TooLarge => "the configuration does not fit a store slot",
            Self::ReadBackMismatch => "what was read back is not what was written",
        })
    }
}

impl core::error::Error for StoreError {}

/// The logical keys and the one-byte ids they have in the payload.
const KEY_TABLE: [(&str, u8); 8] = [
    (KEY_WIFI_SSID, 1),
    (KEY_WIFI_PASS, 2),
    (KEY_WIFI_MODE, 3),
    (KEY_TELEMETRY_URL, 4),
    (KEY_WIFI_IDENTITY, 5),
    (KEY_ENT_CHAIN, 6),
    (KEY_ENT_SEALED, 7),
    (KEY_PROV_DONE, 8),
];

fn key_id(name: &str) -> Option<u8> {
    KEY_TABLE
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, id)| *id)
}

/// The content of one slot: key id to value. Values are scrubbed when the image is dropped.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Image {
    entries: BTreeMap<u8, Vec<u8>>,
}

impl Image {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The value of `name`, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        let id = key_id(name)?;
        self.entries.get(&id).map(Vec::as_slice)
    }

    /// The value of `name` as text, if present and valid UTF-8.
    #[must_use]
    pub fn get_str(&self, name: &str) -> Option<&str> {
        core::str::from_utf8(self.get(name)?).ok()
    }

    /// Set `name`.
    ///
    /// # Errors
    /// [`StoreError::UnknownKey`].
    pub fn set(&mut self, name: &str, value: &[u8]) -> Result<(), StoreError> {
        let id = key_id(name).ok_or(StoreError::UnknownKey)?;
        if let Some(mut old) = self.entries.insert(id, value.to_vec()) {
            scrub_bytes(&mut old);
        }
        Ok(())
    }

    /// Remove `name`. Removing a key that is not there is not an error.
    pub fn remove(&mut self, name: &str) {
        if let Some(id) = key_id(name) {
            if let Some(mut old) = self.entries.remove(&id) {
                scrub_bytes(&mut old);
            }
        }
    }

    /// Number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Entries as `id (1) | length (2, big endian) | value`, in id order.
    fn encode(&self) -> Result<SecretBytes, StoreError> {
        let mut total = 0usize;
        for value in self.entries.values() {
            if value.len() > usize::from(u16::MAX) {
                return Err(StoreError::TooLarge);
            }
            total += 3 + value.len();
        }
        if total > STORE_MAX_PAYLOAD_BYTES {
            return Err(StoreError::TooLarge);
        }
        let mut payload = SecretBytes::with_capacity(total);
        for (id, value) in &self.entries {
            let length = u16::try_from(value.len()).map_err(|_| StoreError::TooLarge)?;
            payload
                .push_within_capacity(&[*id])
                .and_then(|()| payload.push_within_capacity(&length.to_be_bytes()))
                .and_then(|()| payload.push_within_capacity(value))
                .map_err(|_| StoreError::TooLarge)?;
        }
        Ok(payload)
    }

    /// The inverse of [`Image::encode`]. Strict: an unknown id, a duplicate id, a length that runs
    /// past the end or a trailing byte makes the whole payload invalid.
    fn decode(payload: &[u8]) -> Option<Self> {
        let mut image = Self::new();
        let mut rest = payload;
        while !rest.is_empty() {
            let (&id, tail) = rest.split_first()?;
            let (length_bytes, tail) = tail.split_at_checked(2)?;
            let length = usize::from(u16::from_be_bytes([
                *length_bytes.first()?,
                *length_bytes.get(1)?,
            ]));
            let (value, tail) = tail.split_at_checked(length)?;
            if !KEY_TABLE.iter().any(|(_, known)| *known == id) {
                return None;
            }
            if image.entries.insert(id, value.to_vec()).is_some() {
                return None;
            }
            rest = tail;
        }
        Some(image)
    }
}

impl Drop for Image {
    fn drop(&mut self) {
        for value in self.entries.values_mut() {
            scrub_bytes(value);
        }
    }
}

impl fmt::Debug for Image {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Image")
            .field("entries", &self.entries.len())
            .finish()
    }
}

/// An image being built in RAM. It is the [`KeyValueStore`] a commit writes through; nothing reaches
/// flash until [`ConfigStore::write_inactive`], so a commit that fails half-way costs no flash cycle
/// and leaves nothing behind.
#[derive(Default)]
pub struct ImageStage {
    image: RefCell<Image>,
}

impl ImageStage {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of what has been written so far.
    #[must_use]
    pub fn snapshot(&self) -> Image {
        self.image.borrow().clone()
    }
}

impl KeyValueStore for ImageStage {
    type Error = StoreError;

    fn set_str(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.image.borrow_mut().set(key, value.as_bytes())
    }

    fn set_raw(&self, key: &str, value: &[u8]) -> Result<(), StoreError> {
        self.image.borrow_mut().set(key, value)
    }

    fn remove(&self, key: &str) -> Result<(), StoreError> {
        self.image.borrow_mut().remove(key);
        Ok(())
    }
}

/// CRC-32 (IEEE 802.3, reflected, as in zlib and Ethernet). Bitwise: the payload is a few kilobytes
/// and written once per provisioning.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[derive(Clone, Copy)]
struct Active {
    slot: u8,
    seq: u32,
}

/// A slot that has been written and verified but is not yet valid (its marker is blank).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingSlot {
    slot: u8,
    seq: u32,
}

struct Header {
    magic: u32,
    seq: u32,
    len: u32,
    crc: u32,
    marker: u32,
}

/// The store: two slots in `[base, base + STORE_REGION_BYTES)` of `flash`.
pub struct ConfigStore<F: NorFlash> {
    flash: F,
    base: u32,
    active: Option<Active>,
    image: Image,
}

impl<F: NorFlash> ConfigStore<F> {
    /// Open the store at `base` (the offset of the `app_cfg` partition) and load the newest valid slot.
    /// A store that has never been written, or whose slots are all damaged, opens empty: the device
    /// is then unprovisioned.
    ///
    /// # Errors
    /// [`StoreError::Geometry`] when the flash cannot hold the layout.
    pub fn open(flash: F, base: u32) -> Result<Self, StoreError> {
        let aligned = STORE_SLOT_BYTES % F::ERASE_SIZE == 0
            && F::WRITE_SIZE >= 1
            && F::WRITE_SIZE <= 4
            && 4 % F::WRITE_SIZE == 0
            && (base as usize) % F::ERASE_SIZE == 0
            && (base as usize) + STORE_REGION_BYTES <= flash.capacity();
        if !aligned {
            return Err(StoreError::Geometry);
        }
        let mut store = Self {
            flash,
            base,
            active: None,
            image: Image::new(),
        };
        store.scan();
        Ok(store)
    }

    /// What the newest valid slot holds.
    #[must_use]
    pub const fn image(&self) -> &Image {
        &self.image
    }

    /// Give the flash back.
    #[must_use]
    pub fn into_flash(self) -> F {
        self.flash
    }

    fn slot_base(&self, slot: u8) -> u32 {
        self.base + u32::from(slot) * (STORE_SLOT_BYTES as u32)
    }

    fn read_header(&mut self, slot: u8) -> Option<Header> {
        let mut raw = [0u8; STORE_HEADER_BYTES];
        self.flash.read(self.slot_base(slot), &mut raw).ok()?;
        let word = |index: usize| {
            u32::from_be_bytes([
                raw[4 * index],
                raw[4 * index + 1],
                raw[4 * index + 2],
                raw[4 * index + 3],
            ])
        };
        Some(Header {
            magic: word(0),
            seq: word(1),
            len: word(2),
            crc: word(3),
            marker: word(4),
        })
    }

    /// The image of `slot`, if its magic, length and CRC are right. `need_marker` says whether the
    /// valid marker must be set (a slot in use) or may be blank (a slot just written).
    fn read_slot(&mut self, slot: u8, need_marker: bool) -> Option<(u32, Image)> {
        let header = self.read_header(slot)?;
        let length = usize::try_from(header.len).ok()?;
        if header.magic != STORE_MAGIC || length > STORE_MAX_PAYLOAD_BYTES {
            return None;
        }
        if need_marker && header.marker != STORE_VALID_MARKER {
            return None;
        }
        let mut payload = SecretBuf::zeroed(length);
        let offset = self.slot_base(slot) + STORE_HEADER_BYTES as u32;
        if length > 0 {
            self.flash.read(offset, payload.as_mut_slice()).ok()?;
        }
        if crc32(payload.as_slice()) != header.crc {
            return None;
        }
        Some((header.seq, Image::decode(payload.as_slice())?))
    }

    fn scan(&mut self) {
        let first = self.read_slot(0, true);
        let second = self.read_slot(1, true);
        let newer = |a: u32, b: u32| (a.wrapping_sub(b) as i32) > 0;
        let chosen = match (first, second) {
            (Some((a, image_a)), Some((b, image_b))) => {
                if newer(b, a) {
                    Some((1u8, b, image_b))
                } else {
                    Some((0u8, a, image_a))
                }
            }
            (Some((a, image_a)), None) => Some((0u8, a, image_a)),
            (None, Some((b, image_b))) => Some((1u8, b, image_b)),
            (None, None) => None,
        };
        match chosen {
            Some((slot, seq, image)) => {
                self.active = Some(Active { slot, seq });
                self.image = image;
            }
            None => {
                self.active = None;
                self.image = Image::new();
            }
        }
    }

    /// Write `image` to the slot that is not in use: erase it, write header (marker blank) and payload,
    /// read it back and compare. The slot is **not** valid yet.
    ///
    /// # Errors
    /// [`StoreError::TooLarge`], [`StoreError::Flash`] or [`StoreError::ReadBackMismatch`].
    pub fn write_inactive(&mut self, image: &Image) -> Result<PendingSlot, StoreError> {
        let target = self.active.map_or(0, |active| 1 - active.slot);
        let seq = self.active.map_or(1, |active| active.seq.wrapping_add(1));
        let payload = image.encode()?;
        let padded = payload.len().div_ceil(4) * 4;
        let mut buffer = SecretBytes::with_capacity(STORE_HEADER_BYTES + padded);
        let length = u32::try_from(payload.len()).map_err(|_| StoreError::TooLarge)?;
        let fits = buffer
            .push_within_capacity(&STORE_MAGIC.to_be_bytes())
            .and_then(|()| buffer.push_within_capacity(&seq.to_be_bytes()))
            .and_then(|()| buffer.push_within_capacity(&length.to_be_bytes()))
            .and_then(|()| buffer.push_within_capacity(&crc32(payload.as_slice()).to_be_bytes()))
            .and_then(|()| buffer.push_within_capacity(&[0xFF; 4]))
            .and_then(|()| buffer.push_within_capacity(payload.as_slice()))
            .and_then(|()| buffer.push_within_capacity(&alloc::vec![0xFF; padded - payload.len()]));
        fits.map_err(|_| StoreError::TooLarge)?;
        let start = self.slot_base(target);
        self.flash
            .erase(start, start + STORE_SLOT_BYTES as u32)
            .map_err(|_| StoreError::Flash)?;
        self.flash
            .write(start, buffer.as_slice())
            .map_err(|_| StoreError::Flash)?;
        let pending = PendingSlot { slot: target, seq };
        if self.read_pending(&pending)? != *image {
            return Err(StoreError::ReadBackMismatch);
        }
        Ok(pending)
    }

    /// Read a slot written by [`ConfigStore::write_inactive`] back, as a boot would read it (magic,
    /// length, CRC, TLV), but without the valid marker.
    ///
    /// # Errors
    /// [`StoreError::ReadBackMismatch`] when the slot does not hold what was written.
    pub fn read_pending(&mut self, pending: &PendingSlot) -> Result<Image, StoreError> {
        match self.read_slot(pending.slot, false) {
            Some((seq, image)) if seq == pending.seq => Ok(image),
            _ => Err(StoreError::ReadBackMismatch),
        }
    }

    /// Make a verified slot the valid one by writing its marker, the last word of the commit, and check
    /// that a boot would now load it. `image` is what the slot holds.
    ///
    /// # Errors
    /// [`StoreError::Flash`] or [`StoreError::ReadBackMismatch`].
    pub fn activate(&mut self, pending: PendingSlot, image: Image) -> Result<(), StoreError> {
        let marker_at = self.slot_base(pending.slot) + 16;
        self.flash
            .write(marker_at, &STORE_VALID_MARKER.to_be_bytes())
            .map_err(|_| StoreError::Flash)?;
        match self.read_slot(pending.slot, true) {
            Some((seq, loaded)) if seq == pending.seq && loaded == image => {
                self.active = Some(Active {
                    slot: pending.slot,
                    seq,
                });
                self.image = image;
                Ok(())
            }
            _ => Err(StoreError::ReadBackMismatch),
        }
    }

    /// Erase both slots: the personality reset of the configuration (REQ-SEC-013). Afterwards the
    /// store is empty and the device unprovisioned.
    ///
    /// # Errors
    /// [`StoreError::Flash`].
    pub fn erase_all(&mut self) -> Result<(), StoreError> {
        self.flash
            .erase(self.base, self.base + STORE_REGION_BYTES as u32)
            .map_err(|_| StoreError::Flash)?;
        self.active = None;
        self.image = Image::new();
        Ok(())
    }
}

/// What a boot reads out of an image (REQ-PROV-006): the values of [`StoredValues`], borrowed.
#[must_use]
pub fn stored_values(
    image: &Image,
    key_protection: KeyProtection,
    kek_present: bool,
) -> StoredValues<'_> {
    StoredValues {
        done: image.get_str(KEY_PROV_DONE) == Some(PROV_DONE_VALUE),
        ssid: image.get_str(KEY_WIFI_SSID),
        password: image.get_str(KEY_WIFI_PASS),
        mode: image.get_str(KEY_WIFI_MODE),
        telemetry_url: image.get_str(KEY_TELEMETRY_URL),
        identity: image.get_str(KEY_WIFI_IDENTITY),
        chain_pem: image.get_str(KEY_ENT_CHAIN),
        sealed_key: image.get(KEY_ENT_SEALED),
        key_protection,
        kek_present,
    }
}

/// REQ-PROV-006: the commit marker decides the state; invalid stored data never stops the boot.
/// `key_protection` is what the device's vault provides (REQ-KEY-001) and `kek_present` whether the
/// vault can still open the sealed key (REQ-VAULT-005).
#[must_use]
pub fn load_provisioning<F: NorFlash>(
    store: &ConfigStore<F>,
    key_protection: KeyProtection,
    kek_present: bool,
) -> Provisioning {
    Provisioning::from_stored_values(&stored_values(store.image(), key_protection, kek_present))
}

/// REQ-PROV-008, REQ-PROV-012: write the committed configuration. The image is built through a
/// [`Transaction`], written to the inactive slot, read back (CRC and content), loaded through the same
/// code a boot uses and compared with `config`, and only then made valid. Any failure leaves the
/// previous configuration in place and nothing behind.
///
/// # Errors
/// [`StoreError`].
pub fn persist_config<F: NorFlash>(
    store: &mut ConfigStore<F>,
    config: &DeviceConfig,
    key_protection: KeyProtection,
) -> Result<(), StoreError> {
    let stage = ImageStage::new();
    let mut transaction = Transaction::new(&stage);
    transaction.set_str(KEY_WIFI_SSID, &config.ssid)?;
    transaction.set_str(KEY_WIFI_MODE, config.mode.as_str())?;
    transaction.set_str(KEY_TELEMETRY_URL, &config.telemetry_url)?;
    match &config.enterprise {
        Some(enterprise) => {
            transaction.set_str(KEY_WIFI_IDENTITY, &enterprise.identity)?;
            transaction.set_raw(KEY_ENT_CHAIN, enterprise.chain_pem.as_bytes())?;
            transaction.set_raw(KEY_ENT_SEALED, &enterprise.sealed_key)?;
        }
        None => transaction.set_str(KEY_WIFI_PASS, config.password.expose())?,
    }
    transaction.set_str(KEY_PROV_DONE, PROV_DONE_VALUE)?;
    let image = stage.snapshot();
    let pending = store.write_inactive(&image)?;
    let read_back = store.read_pending(&pending)?;
    // The KEK was made for this commit moments ago, so for the read-back it is present.
    let values = stored_values(&read_back, key_protection, true);
    if !(values.done && stored_values_match(config, &values)) {
        return Err(StoreError::ReadBackMismatch);
    }
    transaction.finish();
    store.activate(pending, image)
}
