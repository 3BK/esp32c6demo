//! Flash access: one `FlashStorage`, shared by the configuration store and the KEK-handle sector
//! (REQ-STORE-001, REQ-RAII-004).
//!
//! The flash driver is wrapped in a blocking mutex and handed out as [`FlashHandle`] values that
//! implement the `embedded-storage` `NorFlash` traits, so the library's [`ConfigStore`] and
//! [`FlashHandleSlot`] (both host-tested) run on it unchanged. The lock is taken for one driver call
//! at a time: a flash erase stops instruction fetch from flash for its duration, so nothing else
//! could run anyway (R-42).
//!
//! Where the store lives is read from the partition table (`partitions.csv`), not hard-coded: a wrong
//! offset would overwrite the application or a bootloader. Both partitions must have exactly the
//! size the library expects, or the store is refused and the device stays unprovisioned.
//!
//! Corrected from the first firmware build: `FlashStorage` implements the `embedded-storage` traits only
//! with esp-storage's `embedded-storage` feature (now enabled in Cargo.toml); the partition table is
//! parsed by the library (`partition_table.rs`, host-tested) instead of esp-bootloader-esp-idf, whose
//! `partitions` module is configured out in 0.7. esp-storage 0.11 is deprecated upstream in favour of
//! `esp_hal::flash`; moving to it is left for a later release.
//! UNVERIFIED: `esp_storage::FlashStorage::new(peripherals.FLASH)`. The `embedded_storage::nor_flash`
//! traits are the 0.3 API.
use core::cell::RefCell;

use embassy_sync::blocking_mutex::Mutex as BlockingMutex;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex as Raw;
use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};
use esp_storage::FlashStorage;
use esp32c6_embassy_demo::contract::{CONFIG_PARTITION_LABEL, STORE_REGION_BYTES};
use esp32c6_embassy_demo::partition_table::{
    PARTITION_TABLE_MAX_BYTES, PARTITION_TABLE_OFFSET, TYPE_DATA, find_partition,
};

/// The label of the KEK-handle partition and its size (one erase sector).
pub const HANDLE_PARTITION_LABEL: &str = "kek_slot";
pub const HANDLE_PARTITION_BYTES: usize = 4096;

/// The driver, behind the lock.
pub type SharedFlash = BlockingMutex<Raw, RefCell<FlashStorage<'static>>>;

/// A copyable handle to the shared flash driver.
#[derive(Clone, Copy)]
pub struct FlashHandle(&'static SharedFlash);

impl FlashHandle {
    #[must_use]
    pub const fn new(flash: &'static SharedFlash) -> Self {
        Self(flash)
    }
}

/// A flash error. The detail of the driver's error is not kept (it can name an address, never data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlashFault;

impl NorFlashError for FlashFault {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::Other
    }
}

impl ErrorType for FlashHandle {
    type Error = FlashFault;
}

impl ReadNorFlash for FlashHandle {
    const READ_SIZE: usize = <FlashStorage<'static> as ReadNorFlash>::READ_SIZE;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashFault> {
        self.0
            .lock(|flash| flash.borrow_mut().read(offset, bytes))
            .map_err(|_| FlashFault)
    }

    fn capacity(&self) -> usize {
        self.0.lock(|flash| flash.borrow().capacity())
    }
}

impl NorFlash for FlashHandle {
    const WRITE_SIZE: usize = <FlashStorage<'static> as NorFlash>::WRITE_SIZE;
    const ERASE_SIZE: usize = <FlashStorage<'static> as NorFlash>::ERASE_SIZE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), FlashFault> {
        self.0
            .lock(|flash| flash.borrow_mut().erase(from, to))
            .map_err(|_| FlashFault)
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashFault> {
        self.0
            .lock(|flash| flash.borrow_mut().write(offset, bytes))
            .map_err(|_| FlashFault)
    }
}

/// Where the two partitions are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub config_offset: u32,
    pub handle_offset: u32,
}

/// Why the partitions could not be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    TableUnreadable,
    Missing,
    WrongSize,
}

/// Find `app_cfg` and `kek_slot` in the partition table. The table is read from flash at 0x8000 and
/// parsed by `esp32c6_embassy_demo::partition_table` (host-tested; the partition API of
/// esp-bootloader-esp-idf 0.7 is gated behind unstable features). Both must be `data` partitions with
/// exactly the sizes the store needs, sector aligned, and must not overlap.
pub fn find_layout(flash: &SharedFlash) -> Result<Layout, LayoutError> {
    let mut table = [0u8; PARTITION_TABLE_MAX_BYTES];
    flash
        .lock(|flash| flash.borrow_mut().read(PARTITION_TABLE_OFFSET, &mut table))
        .map_err(|_| LayoutError::TableUnreadable)?;
    let config = find_partition(&table, CONFIG_PARTITION_LABEL)
        .map_err(|_| LayoutError::TableUnreadable)?
        .ok_or(LayoutError::Missing)?;
    let handle = find_partition(&table, HANDLE_PARTITION_LABEL)
        .map_err(|_| LayoutError::TableUnreadable)?
        .ok_or(LayoutError::Missing)?;
    let sizes_right = config.size as usize == STORE_REGION_BYTES
        && handle.size as usize == HANDLE_PARTITION_BYTES;
    let shape_right = config.kind == TYPE_DATA
        && handle.kind == TYPE_DATA
        && config.offset % 0x1000 == 0
        && handle.offset % 0x1000 == 0;
    let apart = match (config.end(), handle.end()) {
        (Some(config_end), Some(handle_end)) => {
            config_end <= handle.offset || handle_end <= config.offset
        }
        _ => false,
    };
    if !(sizes_right && shape_right && apart) {
        return Err(LayoutError::WrongSize);
    }
    Ok(Layout {
        config_offset: config.offset,
        handle_offset: handle.offset,
    })
}
