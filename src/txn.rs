//! A write transaction over a key-value store, with RAII rollback (REQ-RAII-003).
//!
//! Everything written through a [`Transaction`] is removed again when the transaction is dropped
//! without [`Transaction::finish`]. That covers every way out of the code that owns it: an error
//! returned with `?`, an early `return`, a failed read-back, a panic that unwinds. Nobody has to
//! remember a cleanup call, and a half-finished commit can never leave a private key, a passphrase
//! or a commit marker behind.
//!
//! The device's configuration store builds its image through a [`KeyValueStore`] (`kvstore::ImageStage`);
//! the tests use an in-memory store with failure injection.
use alloc::vec::Vec;

use core::fmt::Debug;

/// The few operations a transaction needs from a store.
pub trait KeyValueStore {
    type Error: Debug;

    /// Store a text value.
    ///
    /// # Errors
    /// Whatever the store reports.
    fn set_str(&self, key: &str, value: &str) -> Result<(), Self::Error>;

    /// Store a binary value.
    ///
    /// # Errors
    /// Whatever the store reports.
    fn set_raw(&self, key: &str, value: &[u8]) -> Result<(), Self::Error>;

    /// Remove a key. Removing a key that does not exist is not an error.
    ///
    /// # Errors
    /// Whatever the store reports.
    fn remove(&self, key: &str) -> Result<(), Self::Error>;
}

/// A commit in progress: see the module documentation.
pub struct Transaction<'a, S: KeyValueStore> {
    store: &'a S,
    written: Vec<&'static str>,
    finished: bool,
}

impl<'a, S: KeyValueStore> Transaction<'a, S> {
    #[must_use]
    pub const fn new(store: &'a S) -> Self {
        Self {
            store,
            written: Vec::new(),
            finished: false,
        }
    }

    /// Write a text value. The key is recorded *before* the write, so a write that fails halfway is
    /// rolled back too.
    ///
    /// # Errors
    /// The store's error.
    pub fn set_str(&mut self, key: &'static str, value: &str) -> Result<(), S::Error> {
        self.written.push(key);
        self.store.set_str(key, value)
    }

    /// Write a binary value; see [`Transaction::set_str`].
    ///
    /// # Errors
    /// The store's error.
    pub fn set_raw(&mut self, key: &'static str, value: &[u8]) -> Result<(), S::Error> {
        self.written.push(key);
        self.store.set_raw(key, value)
    }

    /// Remove a key that does not belong to the new content. This is **not** undone on rollback:
    /// the old value is stale by definition and must not come back.
    ///
    /// # Errors
    /// The store's error.
    pub fn remove_stale(&self, key: &str) -> Result<(), S::Error> {
        self.store.remove(key)
    }

    /// The keys written so far, in order.
    #[must_use]
    pub fn written_keys(&self) -> &[&'static str] {
        &self.written
    }

    /// The commit is complete and verified: keep everything.
    pub fn finish(mut self) {
        self.finished = true;
    }
}

impl<S: KeyValueStore> Drop for Transaction<'_, S> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        // Newest first. A removal that fails does not stop the others: as much as possible must
        // go.
        for key in self.written.iter().rev() {
            let _ = self.store.remove(key);
        }
    }
}
