//! Reading the ESP-IDF partition table (REQ-STORE-004). Pure logic, tested on the host.
//!
//! The firmware must know where its two data partitions (`app_cfg`, `kek_slot`) are before it touches
//! flash: a wrong offset would overwrite the application or the bootloader. The table is written by
//! `espflash` from `partitions.csv` at flash offset 0x8000 in the documented ESP-IDF binary format:
//!
//! ```text
//!   entry (32 bytes): magic AA 50 | type (1) | subtype (1) | offset (4, LE) | size (4, LE)
//!                     | label (16, NUL-padded) | flags (4, LE)
//!   MD5 entry:        EB EB FF..FF | 16-byte MD5 of the preceding entries   (optional)
//!   end:              32 bytes of FF
//! ```
//!
//! 0.9.0 first used `esp_bootloader_esp_idf::partitions`. In esp-bootloader-esp-idf 0.7 that module is
//! gated behind unstable features and its flash type changed with the deprecation of esp-storage, so the
//! firmware now parses the table itself: this module is small, has no dependency, and is checked by
//! `tests/partition_table.rs`. The MD5 entry is skipped, not verified (no MD5 code in this crate); the
//! firmware compensates by checking that both partitions have the type `data`, the exact sizes the store
//! needs, sector alignment, and no overlap with each other.

/// Where the table is in flash (the ESP-IDF and espflash default).
pub const PARTITION_TABLE_OFFSET: u32 = 0x8000;
/// The largest table the format allows (95 entries, the MD5 entry and the end marker fit in it).
pub const PARTITION_TABLE_MAX_BYTES: usize = 0xC00;
/// Size of one entry.
pub const ENTRY_BYTES: usize = 32;
/// Partition type of a data partition.
pub const TYPE_DATA: u8 = 0x01;

const ENTRY_MAGIC: [u8; 2] = [0xAA, 0x50];
const MD5_MAGIC: [u8; 2] = [0xEB, 0xEB];
const LABEL_BYTES: usize = 16;

/// One partition of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionEntry {
    pub kind: u8,
    pub subtype: u8,
    pub offset: u32,
    pub size: u32,
    pub flags: u32,
    label: [u8; LABEL_BYTES],
}

impl PartitionEntry {
    /// The label, up to the first NUL. A label that is not UTF-8 reads as empty and so matches nothing.
    #[must_use]
    pub fn label(&self) -> &str {
        let end = self.label.iter().position(|&b| b == 0).unwrap_or(LABEL_BYTES);
        core::str::from_utf8(self.label.get(..end).unwrap_or(&[])).unwrap_or("")
    }

    /// Exclusive end offset; `None` when offset + size overflows.
    #[must_use]
    pub const fn end(&self) -> Option<u32> {
        self.offset.checked_add(self.size)
    }

    fn parse(raw: &[u8]) -> Option<Self> {
        let word = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes([
                *raw.get(at)?,
                *raw.get(at + 1)?,
                *raw.get(at + 2)?,
                *raw.get(at + 3)?,
            ]))
        };
        let mut label = [0u8; LABEL_BYTES];
        label.copy_from_slice(raw.get(12..12 + LABEL_BYTES)?);
        Some(Self {
            kind: *raw.get(2)?,
            subtype: *raw.get(3)?,
            offset: word(4)?,
            size: word(8)?,
            flags: word(28)?,
            label,
        })
    }
}

/// Why a table cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionTableError {
    /// An entry that is neither a partition, the MD5 entry nor the end marker.
    BadEntry,
    /// The data ends in the middle of an entry, before the end marker.
    Truncated,
    /// Two partitions have the same label: which one is meant would be a guess.
    DuplicateLabel,
}

/// Find the partition labelled `label`. `Ok(None)` when the table is well formed and has no such
/// partition.
///
/// # Errors
/// [`PartitionTableError`] when the table is not well formed (anywhere, not only before the match: a
/// table that is damaged after the partition is not trusted either).
pub fn find_partition(
    table: &[u8],
    label: &str,
) -> Result<Option<PartitionEntry>, PartitionTableError> {
    let mut found: Option<PartitionEntry> = None;
    let mut rest = table;
    loop {
        if rest.is_empty() {
            // The whole buffer was entries: a full table without an end marker is still well formed.
            return Ok(found);
        }
        let Some(raw) = rest.get(..ENTRY_BYTES) else {
            return Err(PartitionTableError::Truncated);
        };
        rest = rest.get(ENTRY_BYTES..).unwrap_or(&[]);
        if raw.iter().all(|&b| b == 0xFF) {
            return Ok(found);
        }
        if raw.starts_with(&MD5_MAGIC) {
            continue;
        }
        if !raw.starts_with(&ENTRY_MAGIC) {
            return Err(PartitionTableError::BadEntry);
        }
        let entry = PartitionEntry::parse(raw).ok_or(PartitionTableError::Truncated)?;
        if !label.is_empty() && entry.label() == label {
            if found.is_some() {
                return Err(PartitionTableError::DuplicateLabel);
            }
            found = Some(entry);
        }
    }
}
