//! C library symbols that the Mbed TLS C code inside `mbedtls-rs-sys` needs and a bare-metal target
//! does not have (REQ-BLD-002).
//!
//! The first firmware build to get past compilation failed to link with
//! `rust-lld: error: undefined symbol: memchr`, referenced by `mbedtls_x509_dn_gets` in `x509.c`. The
//! linker reports every undefined symbol at once, and `memchr` was the only one: `compiler_builtins`
//! already provides `memcpy`, `memmove`, `memset`, `memcmp` and `bcmp`.
//!
//! This file is the ONLY place in the crate with `unsafe` code (scripts/validate_contracts.py fails
//! otherwise, and every `unsafe` block must carry a `SAFETY:` comment). It is the C contract itself
//! that is unsafe: the C caller passes a raw pointer and a length.
#![allow(unsafe_code)]

use core::ffi::{c_int, c_void};

/// ISO C `memchr`: the first byte equal to `(unsigned char)c` in the `n` bytes at `s`, or null.
///
/// # Safety
/// The caller (C code) guarantees that `s` points to at least `n` readable bytes, as the C standard
/// requires of every `memchr` caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memchr(s: *const c_void, c: c_int, n: usize) -> *mut c_void {
    let bytes = s.cast::<u8>();
    // C converts `c` to unsigned char: only the low eight bits count.
    let needle = (c & 0xFF) as u8;
    for index in 0..n {
        // SAFETY: `index < n`, and the caller guarantees `n` readable bytes at `s`.
        let byte = unsafe { *bytes.add(index) };
        if byte == needle {
            // SAFETY: the same offset, still inside the caller's buffer.
            return unsafe { bytes.add(index) }.cast_mut().cast();
        }
    }
    core::ptr::null_mut()
}
