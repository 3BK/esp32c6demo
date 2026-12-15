//! Owned secrets with scoped lifetimes (RAII): the value is overwritten when its owner goes out of
//! scope, on every path (early `return`, `?`, panic unwinding) and without anyone having to remember
//! a cleanup call (REQ-RAII-001, REQ-RAII-002).
//!
//! What this does and does not do. It overwrites the buffer that *this value owns* before that
//! buffer is released, and it never lets a secret's buffer be reallocated (a reallocation would
//! leave the old, unscrubbed buffer behind in the heap). It cannot reach copies made elsewhere (the
//! BLE stack, the supplicant, the allocator's free lists, CPU registers). It is therefore an
//! exposure-window reduction, not a guarantee; `docs/KEY-PROTECTION.md` lists what remains.
//!
//! The crate forbids `unsafe`, so the overwrite is a plain `fill(0)` followed by
//! [`core::hint::black_box`], which the optimiser must treat as a use of the zeroed memory.
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use core::fmt;

/// Overwrite `bytes` with zeros in a way the optimiser may not remove.
pub fn scrub_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(&*bytes);
}

/// Overwrite every element of `items` with its default value in a way the optimiser may not remove
/// (round keys, hash states and other working memory that held key-derived words).
pub fn scrub_slice<T: Copy + Default>(items: &mut [T]) {
    items.fill(T::default());
    core::hint::black_box(&*items);
}

/// Borrowed buffer that is overwritten when the guard is dropped, for stack arrays and caller-owned
/// buffers that held a secret for a moment (a BLE write payload, a read-back buffer).
pub struct ScrubOnDrop<'a> {
    bytes: &'a mut [u8],
}

impl<'a> ScrubOnDrop<'a> {
    #[must_use]
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes }
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.bytes
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.bytes
    }
}

impl Drop for ScrubOnDrop<'_> {
    fn drop(&mut self) {
        scrub_bytes(self.bytes);
    }
}

/// Heap byte buffer that is zeroed over its whole capacity when dropped. Used for read buffers and
/// for the NUL-terminated copies handed to C code.
#[derive(Default)]
pub struct SecretBuf {
    bytes: Vec<u8>,
}

impl SecretBuf {
    /// `len` zero bytes, ready to be filled by a read call.
    #[must_use]
    pub fn zeroed(len: usize) -> Self {
        Self {
            bytes: vec![0u8; len],
        }
    }

    /// A copy of `text` followed by one NUL byte (the form C APIs expect). Allocated once, so the
    /// buffer never moves; the pointer from [`SecretBuf::as_ptr`] stays valid for the life of the
    /// value.
    #[must_use]
    pub fn from_text_nul(text: &str) -> Self {
        let mut bytes = Vec::with_capacity(text.len() + 1);
        bytes.extend_from_slice(text.as_bytes());
        bytes.push(0);
        Self { bytes }
    }

    /// A copy of `data`, exactly as it is (no terminator), for C APIs that take a pointer and a
    /// length (a DER structure). Allocated once, so the pointer stays valid for the life of the value.
    #[must_use]
    pub fn from_bytes(data: &[u8]) -> Self {
        let mut bytes = Vec::with_capacity(data.len());
        bytes.extend_from_slice(data);
        Self { bytes }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.bytes.as_ptr()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl Drop for SecretBuf {
    fn drop(&mut self) {
        let capacity = self.bytes.capacity();
        self.bytes.clear();
        self.bytes.resize(capacity, 0);
        core::hint::black_box(&self.bytes);
    }
}

impl fmt::Debug for SecretBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBuf(<redacted>)")
    }
}

/// The text did not fit in the capacity reserved for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapacityError;

/// Secret bytes (a decrypted PKCS#8 key) with the guarantees of [`SecretString`]: the whole buffer is
/// overwritten when it is cleared, truncated or dropped; it never reallocates (bytes are appended only
/// within the capacity reserved up front); `Debug` shows nothing; equality is constant-time; a clone is
/// an independent secret.
#[derive(Default)]
pub struct SecretBytes {
    bytes: Vec<u8>,
}

impl SecretBytes {
    #[must_use]
    pub const fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    /// An empty secret with room for exactly `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
        }
    }

    /// A copy of `data`, sized exactly.
    #[must_use]
    pub fn from_slice(data: &[u8]) -> Self {
        let mut secret = Self::with_capacity(data.len());
        secret.bytes.extend_from_slice(data);
        secret
    }

    /// The value. Keep the returned reference short-lived: do not store it or log it.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    /// Append `data` if it fits in the capacity that is already reserved. Never reallocates.
    ///
    /// # Errors
    /// [`CapacityError`] when the bytes would not fit.
    pub fn push_within_capacity(&mut self, data: &[u8]) -> Result<(), CapacityError> {
        if self.bytes.len() + data.len() > self.bytes.capacity() {
            return Err(CapacityError);
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    /// Keep the first `len` bytes; the rest is overwritten first. A no-op when `len` is not smaller.
    pub fn truncate(&mut self, len: usize) {
        if let Some(tail) = self.bytes.get_mut(len..) {
            scrub_bytes(tail);
        }
        self.bytes.truncate(len);
    }

    /// Overwrite the whole buffer with zeros and make the value empty. The allocation is kept.
    pub fn clear(&mut self) {
        let capacity = self.bytes.capacity();
        self.bytes.clear();
        self.bytes.resize(capacity, 0);
        core::hint::black_box(&self.bytes);
        self.bytes.clear();
    }

    /// Constant-time comparison with plain bytes.
    #[must_use]
    pub fn matches(&self, other: &[u8]) -> bool {
        constant_time_eq(&self.bytes, other)
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Clone for SecretBytes {
    fn clone(&self) -> Self {
        Self::from_slice(&self.bytes)
    }
}

impl PartialEq for SecretBytes {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl Eq for SecretBytes {}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes(<redacted>)")
    }
}

/// A text secret (a passphrase, a PEM private key) with these guarantees:
///
/// - its buffer is overwritten, over the whole capacity, when it is cleared or dropped;
/// - it never reallocates: text is appended only within the capacity reserved up front, so no
///   stale copy is left in the heap by growth;
/// - `Debug` shows nothing of the value, and there is no `Display`;
/// - equality is constant-time in the content.
///
/// `Clone` makes a second, independent secret that is scrubbed on its own.
#[derive(Default)]
pub struct SecretString {
    inner: String,
}

impl SecretString {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            inner: String::new(),
        }
    }

    /// An empty secret with room for exactly `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: String::with_capacity(capacity),
        }
    }

    /// A copy of `text`, sized exactly.
    #[must_use]
    pub fn from_text(text: &str) -> Self {
        let mut secret = Self::with_capacity(text.len());
        secret.inner.push_str(text);
        secret
    }

    /// A copy of `text` without any trailing character from `trim` (for example CR and LF).
    #[must_use]
    pub fn from_text_trim_end(text: &str, trim: &[char]) -> Self {
        Self::from_text(text.trim_end_matches(trim))
    }

    /// The value. Keep the returned reference short-lived: do not store it or log it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.inner
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    /// Append `chunk` if it fits in the capacity that is already reserved. Never reallocates.
    ///
    /// # Errors
    /// [`CapacityError`] when the text would not fit.
    pub fn push_within_capacity(&mut self, chunk: &str) -> Result<(), CapacityError> {
        if self.inner.len() + chunk.len() > self.inner.capacity() {
            return Err(CapacityError);
        }
        self.inner.push_str(chunk);
        Ok(())
    }

    /// Append `chunk` with a total of at most `max` bytes. The first append reserves `max` bytes in
    /// one allocation, so later appends (a chunked upload) never move the buffer.
    ///
    /// # Errors
    /// [`CapacityError`] when the total would exceed `max`.
    pub fn append_within(&mut self, chunk: &str, max: usize) -> Result<(), CapacityError> {
        if self.inner.len() + chunk.len() > max {
            return Err(CapacityError);
        }
        if self.inner.capacity() == 0 {
            self.inner.reserve_exact(max);
        }
        self.push_within_capacity(chunk)
    }

    /// Overwrite the whole buffer with zeros and make the value empty. The allocation is kept.
    pub fn clear(&mut self) {
        let mut bytes = core::mem::take(&mut self.inner).into_bytes();
        let capacity = bytes.capacity();
        bytes.clear();
        bytes.resize(capacity, 0);
        core::hint::black_box(&bytes);
        bytes.clear();
        self.inner = String::from_utf8(bytes).unwrap_or_default();
    }

    /// Constant-time comparison with plain text.
    #[must_use]
    pub fn matches(&self, other: &str) -> bool {
        constant_time_eq(self.inner.as_bytes(), other.as_bytes())
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.clear();
    }
}

impl Clone for SecretString {
    fn clone(&self) -> Self {
        let mut copy = Self::with_capacity(self.inner.capacity());
        copy.inner.push_str(&self.inner);
        copy
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.inner.as_bytes(), other.inner.as_bytes())
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// Equality whose running time depends on the lengths only, not on where the first difference is.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut difference = a.len() ^ b.len();
    for index in 0..a.len().max(b.len()) {
        let left = a.get(index).copied().unwrap_or(0);
        let right = b.get(index).copied().unwrap_or(0);
        difference |= usize::from(left ^ right);
    }
    core::hint::black_box(difference) == 0
}
