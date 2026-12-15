//! A RAM flash with NOR semantics and power-loss injection, for the configuration-store tests.
//!
//! Erased bytes are 0xFF; a write can only clear bits (`new = old & written`); writes are 4-byte
//! aligned, sectors are 4096 bytes. `fail_at` makes one operation (counting erases and writes from
//! zero) fail the way a power cut does: the first `torn_bytes` bytes of that write (or the first
//! `torn_bytes` of that erase) reach the chip, the rest do not, and the call returns an error.
#![allow(dead_code)]
use embedded_storage::nor_flash::{
    ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

impl NorFlashError for Fault {
    fn kind(&self) -> NorFlashErrorKind {
        NorFlashErrorKind::Other
    }
}

pub struct RamFlash {
    pub data: Vec<u8>,
    pub operations: usize,
    pub fail_at: Option<usize>,
    pub torn_bytes: usize,
}

impl RamFlash {
    #[must_use]
    pub fn new(size: usize) -> Self {
        Self {
            data: vec![0xFF; size],
            operations: 0,
            fail_at: None,
            torn_bytes: 0,
        }
    }

    /// The operation with this index loses power after `torn_bytes` bytes.
    #[must_use]
    pub fn failing_at(mut self, operation: usize, torn_bytes: usize) -> Self {
        self.fail_at = Some(operation);
        self.torn_bytes = torn_bytes;
        self
    }

    /// The same chip after a power cycle: nothing is failing any more.
    pub fn power_cycle(&mut self) {
        self.fail_at = None;
        self.operations = 0;
    }

    pub fn word(&self, offset: usize) -> u32 {
        u32::from_be_bytes([
            self.data[offset],
            self.data[offset + 1],
            self.data[offset + 2],
            self.data[offset + 3],
        ])
    }

    /// True when `needle` occurs anywhere in the chip.
    pub fn contains(&self, needle: &[u8]) -> bool {
        !needle.is_empty()
            && self
                .data
                .windows(needle.len())
                .any(|window| window == needle)
    }

    fn lose_power_now(&mut self) -> bool {
        let this = self.operations;
        self.operations += 1;
        self.fail_at == Some(this)
    }
}

impl ErrorType for RamFlash {
    type Error = Fault;
}

impl ReadNorFlash for RamFlash {
    const READ_SIZE: usize = 1;

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Fault> {
        let start = offset as usize;
        let end = start.checked_add(bytes.len()).ok_or(Fault)?;
        let source = self.data.get(start..end).ok_or(Fault)?;
        bytes.copy_from_slice(source);
        Ok(())
    }

    fn capacity(&self) -> usize {
        self.data.len()
    }
}

impl NorFlash for RamFlash {
    const WRITE_SIZE: usize = 4;
    const ERASE_SIZE: usize = 4096;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Fault> {
        let (from, to) = (from as usize, to as usize);
        if from % Self::ERASE_SIZE != 0
            || to % Self::ERASE_SIZE != 0
            || from > to
            || to > self.data.len()
        {
            return Err(Fault);
        }
        let torn = self.lose_power_now();
        let limit = if torn {
            (from + self.torn_bytes).min(to)
        } else {
            to
        };
        self.data[from..limit].fill(0xFF);
        if torn { Err(Fault) } else { Ok(()) }
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Fault> {
        let start = offset as usize;
        let end = start.checked_add(bytes.len()).ok_or(Fault)?;
        if start % Self::WRITE_SIZE != 0
            || bytes.len() % Self::WRITE_SIZE != 0
            || end > self.data.len()
        {
            return Err(Fault);
        }
        let torn = self.lose_power_now();
        let count = if torn {
            self.torn_bytes.min(bytes.len())
        } else {
            bytes.len()
        };
        for (cell, byte) in self.data[start..start + count].iter_mut().zip(bytes.iter()) {
            *cell &= *byte;
        }
        if torn { Err(Fault) } else { Ok(()) }
    }
}
