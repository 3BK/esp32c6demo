//! Software PBES2 decryption of an encrypted PKCS#8 private key (REQ-VAULT-004): PBKDF2 with
//! HMAC-SHA-384 or HMAC-SHA-512, then AES-256-CBC with PKCS#7 padding.
//!
//! Why this is here and not a dependency: the device decrypts the uploaded key once, at the commit,
//! to learn whether the passphrase is right and to hand the vault a plain PKCS#8 DER to seal. The
//! ESP32-C6 has no SHA-384 / SHA-512 hardware, so the work is software either way, and the project
//! has no crypto crate in its lock file. The code is small, safe Rust (the crate forbids `unsafe`),
//! works on untrusted input without panicking, wipes its key material, and is checked against
//! published and OpenSSL-generated known answers in `tests/pbes2_kat.rs`.
//!
//! What this is **not**: a general crypto library (decryption only, one cipher), constant-time (the
//! AES tables are indexed by secret bytes, which matters for a cached multi-tenant CPU, not for this
//! single-tenant MCU with uncached data RAM; the padding check is not constant-time and is a local
//! oracle only), or independently reviewed (R-37).
use alloc::vec::Vec;

use crate::contract::{MAX_PBKDF2_ITERATIONS, MAX_PBKDF2_SALT_BYTES, MIN_PBKDF2_ITERATIONS};
use crate::der::{EncryptedPkcs8, Prf};
use crate::secret::{SecretBytes, scrub_slice};

/// SHA-512 round constants: the first 64 bits of the fractional parts of the cube roots of the
/// first 80 primes (FIPS 180-4, 4.2.3).
const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// SHA-512 initial hash value (square roots of the first 8 primes).
const SHA512_H0: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

/// SHA-384 initial hash value (square roots of the 9th to 16th primes).
const SHA384_H0: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

/// The AES S-box and its inverse (FIPS 197, 5.1.1).
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

/// Round constants for the AES-256 key expansion (seven are used).
const RCON: [u8; 7] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40];

/// SHA-384 and SHA-512 work on 1024-bit blocks.
const BLOCK: usize = 128;

/// The two hash functions PBES2 may use here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashKind {
    Sha384,
    Sha512,
}

impl HashKind {
    /// Digest length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    const fn initial(self) -> [u64; 8] {
        match self {
            Self::Sha384 => SHA384_H0,
            Self::Sha512 => SHA512_H0,
        }
    }
}

/// One SHA-384 / SHA-512 computation in progress. `Clone` so a keyed state can be reused, and wiped
/// on drop because an HMAC state is derived from the key.
#[derive(Clone)]
struct Sha2 {
    h: [u64; 8],
    buffer: [u8; BLOCK],
    buffered: usize,
    total: u64,
}

fn compress(h: &mut [u64; 8], block: &[u8]) {
    let mut w = [0u64; 80];
    for (slot, chunk) in w.iter_mut().zip(block.chunks_exact(8)) {
        let mut word = [0u8; 8];
        word.copy_from_slice(chunk);
        *slot = u64::from_be_bytes(word);
    }
    for t in 16..80 {
        let s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7);
        let s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for (&k, &wt) in SHA512_K.iter().zip(w.iter()) {
        let big_s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let choose = (e & f) ^ (!e & g);
        let t1 = hh
            .wrapping_add(big_s1)
            .wrapping_add(choose)
            .wrapping_add(k)
            .wrapping_add(wt);
        let big_s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let t2 = big_s0.wrapping_add(majority);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (state, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *state = state.wrapping_add(value);
    }
    scrub_slice(&mut w);
}

impl Sha2 {
    fn new(kind: HashKind) -> Self {
        Self {
            h: kind.initial(),
            buffer: [0u8; BLOCK],
            buffered: 0,
            total: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buffered > 0 {
            let take = (BLOCK - self.buffered).min(data.len());
            let (head, rest) = data.split_at(take);
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(head);
            self.buffered += take;
            data = rest;
            if self.buffered == BLOCK {
                let block = self.buffer;
                compress(&mut self.h, &block);
                self.buffered = 0;
            }
        }
        while data.len() >= BLOCK {
            let (block, rest) = data.split_at(BLOCK);
            compress(&mut self.h, block);
            data = rest;
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    /// The final state as 64 bytes; only the first `output_len` bytes are the digest.
    fn finish(mut self) -> [u8; 64] {
        let bits = u128::from(self.total) << 3;
        let mut padding = [0u8; 256];
        padding[0] = 0x80;
        let padding_len = if self.buffered < 112 {
            112 - self.buffered
        } else {
            240 - self.buffered
        };
        self.update(&padding[..padding_len]);
        self.update(&bits.to_be_bytes());
        let mut out = [0u8; 64];
        for (chunk, word) in out.chunks_exact_mut(8).zip(self.h.iter()) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

impl Drop for Sha2 {
    fn drop(&mut self) {
        scrub_slice(&mut self.h);
        scrub_slice(&mut self.buffer);
        self.buffered = 0;
        self.total = 0;
    }
}

/// SHA-384 or SHA-512 of `data`.
#[must_use]
pub fn digest(kind: HashKind, data: &[u8]) -> Vec<u8> {
    let mut state = Sha2::new(kind);
    state.update(data);
    state.finish()[..kind.output_len()].to_vec()
}

/// HMAC (RFC 2104) with the key pads already absorbed, so each use costs two compressions less.
struct HmacKey {
    kind: HashKind,
    inner: Sha2,
    outer: Sha2,
}

impl HmacKey {
    fn new(kind: HashKind, key: &[u8]) -> Self {
        let mut block = [0u8; BLOCK];
        if key.len() > BLOCK {
            let hashed = digest(kind, key);
            block[..hashed.len()].copy_from_slice(&hashed);
        } else {
            block[..key.len()].copy_from_slice(key);
        }
        let mut inner_pad = [0x36u8; BLOCK];
        let mut outer_pad = [0x5cu8; BLOCK];
        for ((inner, outer), byte) in inner_pad
            .iter_mut()
            .zip(outer_pad.iter_mut())
            .zip(block.iter())
        {
            *inner ^= *byte;
            *outer ^= *byte;
        }
        let mut inner = Sha2::new(kind);
        inner.update(&inner_pad);
        let mut outer = Sha2::new(kind);
        outer.update(&outer_pad);
        scrub_slice(&mut block);
        scrub_slice(&mut inner_pad);
        scrub_slice(&mut outer_pad);
        Self { kind, inner, outer }
    }

    /// The MAC of the concatenation of `parts`; only the first `output_len` bytes are used.
    fn mac(&self, parts: &[&[u8]]) -> [u8; 64] {
        let mut inner = self.inner.clone();
        for part in parts {
            inner.update(part);
        }
        let inner_digest = inner.finish();
        let mut outer = self.outer.clone();
        outer.update(&inner_digest[..self.kind.output_len()]);
        outer.finish()
    }
}

/// HMAC-SHA-384 or HMAC-SHA-512.
#[must_use]
pub fn hmac(kind: HashKind, key: &[u8], data: &[u8]) -> Vec<u8> {
    HmacKey::new(kind, key).mac(&[data])[..kind.output_len()].to_vec()
}

/// One output block of PBKDF2 (RFC 8018, 5.2) with HMAC-SHA-384 or HMAC-SHA-512, computed in
/// **slices** (REQ-EMB-001).
///
/// On the Embassy executor a task that computes for seconds without awaiting starves every other
/// task (the BLE host, the reset button, the watchdog supervisor). The device decrypts the uploaded
/// key in software at the commit, and 10 000 iterations of SHA-512 on a 32-bit core are seconds of
/// work, so the computation is a resumable state machine: [`Pbkdf2Block::step`] runs a bounded number
/// of iterations and returns, and the caller yields to the executor between calls. The password is
/// not kept: only the HMAC pads derived from it, which are scrubbed on drop.
pub struct Pbkdf2Block {
    hmac: HmacKey,
    h_len: usize,
    iterations: u32,
    done: u32,
    u: [u8; 64],
    t: [u8; 64],
}

impl Pbkdf2Block {
    /// Start block number `block_index` (1 for the first). `iterations` below 1 count as 1.
    #[must_use]
    pub fn new(
        kind: HashKind,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        block_index: u32,
    ) -> Self {
        let hmac = HmacKey::new(kind, password);
        let counter = block_index.to_be_bytes();
        let u = hmac.mac(&[salt, &counter]);
        Self {
            hmac,
            h_len: kind.output_len(),
            iterations: iterations.max(1),
            done: 1,
            u,
            t: u,
        }
    }

    /// Run at most `max_iterations` more iterations. Returns true when the block is complete.
    pub fn step(&mut self, max_iterations: u32) -> bool {
        let mut left = max_iterations;
        while self.done < self.iterations && left > 0 {
            let next = self.hmac.mac(&[&self.u[..self.h_len]]);
            self.u = next;
            for (accumulator, byte) in self.t.iter_mut().zip(self.u.iter()).take(self.h_len) {
                *accumulator ^= *byte;
            }
            self.done += 1;
            left -= 1;
        }
        self.is_done()
    }

    /// True when every iteration has been run.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.done >= self.iterations
    }

    /// Iterations still to run.
    #[must_use]
    pub const fn remaining_iterations(&self) -> u32 {
        self.iterations.saturating_sub(self.done)
    }

    /// Copy the first `out.len()` bytes of the result (at most the hash length) into `out` and
    /// scrub the state. Returns false, writing nothing, when the block is not complete yet.
    pub fn finish(mut self, out: &mut [u8]) -> bool {
        if !self.is_done() {
            return false;
        }
        let take = out.len().min(self.h_len);
        out[..take].copy_from_slice(&self.t[..take]);
        scrub_slice(&mut self.u);
        scrub_slice(&mut self.t);
        true
    }
}

impl Drop for Pbkdf2Block {
    fn drop(&mut self) {
        scrub_slice(&mut self.u);
        scrub_slice(&mut self.t);
    }
}

/// PBKDF2 (RFC 8018, 5.2) with HMAC-SHA-384 or HMAC-SHA-512, all at once. Fills `out`. `iterations`
/// must be at least 1 (the caller enforces the policy limits). The firmware uses
/// [`Pbkdf2Block`] instead, so that the executor is not blocked; this is the same computation.
pub fn pbkdf2(kind: HashKind, password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let h_len = kind.output_len();
    for (index, chunk) in out.chunks_mut(h_len).enumerate() {
        let block_index = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let mut block = Pbkdf2Block::new(kind, password, salt, iterations, block_index);
        block.step(u32::MAX);
        let _ = block.finish(chunk);
    }
}

// --- AES-256, decryption only ---------------------------------------------------------------------

/// AES-256 key schedule (15 round keys of 16 bytes).
struct Aes256 {
    round_keys: [u8; 240],
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

/// Multiplication in GF(2^8) with the AES polynomial.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    product
}

fn add_round_key(state: &mut [u8; 16], key: &[u8]) {
    for (byte, key_byte) in state.iter_mut().zip(key.iter()) {
        *byte ^= *key_byte;
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = INV_SBOX[usize::from(*byte)];
    }
}

/// Row `r` of the state moves right by `r` columns (the state is column-major: byte `r + 4 * c`).
fn inv_shift_rows(state: &mut [u8; 16]) {
    let old = *state;
    for column in 0..4 {
        for row in 0..4 {
            state[row + 4 * ((column + row) % 4)] = old[row + 4 * column];
        }
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let base = 4 * column;
        let a = [
            state[base],
            state[base + 1],
            state[base + 2],
            state[base + 3],
        ];
        state[base] = gmul(a[0], 14) ^ gmul(a[1], 11) ^ gmul(a[2], 13) ^ gmul(a[3], 9);
        state[base + 1] = gmul(a[0], 9) ^ gmul(a[1], 14) ^ gmul(a[2], 11) ^ gmul(a[3], 13);
        state[base + 2] = gmul(a[0], 13) ^ gmul(a[1], 9) ^ gmul(a[2], 14) ^ gmul(a[3], 11);
        state[base + 3] = gmul(a[0], 11) ^ gmul(a[1], 13) ^ gmul(a[2], 9) ^ gmul(a[3], 14);
    }
}

impl Aes256 {
    fn new(key: &[u8; 32]) -> Self {
        let mut round_keys = [0u8; 240];
        round_keys[..32].copy_from_slice(key);
        let mut word = 8usize;
        while word < 60 {
            let previous = 4 * (word - 1);
            let mut temp = [
                round_keys[previous],
                round_keys[previous + 1],
                round_keys[previous + 2],
                round_keys[previous + 3],
            ];
            if word % 8 == 0 {
                temp.rotate_left(1);
                for byte in &mut temp {
                    *byte = SBOX[usize::from(*byte)];
                }
                temp[0] ^= RCON[word / 8 - 1];
            } else if word % 8 == 4 {
                for byte in &mut temp {
                    *byte = SBOX[usize::from(*byte)];
                }
            }
            for (offset, byte) in temp.iter().enumerate() {
                round_keys[4 * word + offset] = round_keys[4 * (word - 8) + offset] ^ byte;
            }
            word += 1;
        }
        Self { round_keys }
    }

    /// The inverse cipher of FIPS 197, 5.3.
    fn decrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[224..240]);
        for round in (1..14).rev() {
            inv_shift_rows(block);
            inv_sub_bytes(block);
            add_round_key(block, &self.round_keys[16 * round..16 * round + 16]);
            inv_mix_columns(block);
        }
        inv_shift_rows(block);
        inv_sub_bytes(block);
        add_round_key(block, &self.round_keys[..16]);
    }
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        scrub_slice(&mut self.round_keys);
    }
}

/// Decrypt one block with AES-256 (exposed for the known-answer tests).
pub fn aes256_decrypt_block(key: &[u8; 32], block: &mut [u8; 16]) {
    Aes256::new(key).decrypt_block(block);
}

/// AES-256-CBC decryption with PKCS#7 padding removed. `None` when the length is not a positive
/// multiple of 16 or the padding is not valid, which is what a wrong key almost always produces.
#[must_use]
pub fn aes256_cbc_decrypt(key: &[u8; 32], iv: &[u8; 16], data: &[u8]) -> Option<SecretBytes> {
    if data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let aes = Aes256::new(key);
    let mut out = SecretBytes::with_capacity(data.len());
    let mut previous = *iv;
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        aes.decrypt_block(&mut block);
        for (byte, chained) in block.iter_mut().zip(previous.iter()) {
            *byte ^= *chained;
        }
        let pushed = out.push_within_capacity(&block);
        scrub_slice(&mut block);
        pushed.ok()?;
        previous.copy_from_slice(chunk);
    }
    let pad = usize::from(*out.as_slice().last()?);
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    let body = out.len() - pad;
    if out.as_slice()[body..]
        .iter()
        .any(|&byte| usize::from(byte) != pad)
    {
        return None;
    }
    out.truncate(body);
    Some(out)
}

/// Why a PBES2 key could not be decrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pbes2Error {
    /// A parameter outside the policy: another PRF or cipher, a malformed IV or salt, too few
    /// iterations.
    Unsupported,
    /// More iterations than the device will run.
    Iterations,
    /// The padding is wrong: the passphrase is wrong (or the key is damaged).
    Passphrase,
}

/// A PBES2 decryption in progress: the PBKDF2 stepper plus what the final AES-256-CBC step needs
/// (REQ-EMB-001). It owns copies of the public parts of the key file (IV, ciphertext) and none of
/// the passphrase.
pub struct Pbes2Job {
    block: Pbkdf2Block,
    iv: [u8; 16],
    ciphertext: Vec<u8>,
}

/// Check a parsed PBES2 `EncryptedPrivateKeyInfo` against the policy and start decrypting it with
/// `passphrase`. Only the first HMAC is computed here; run [`Pbes2Job::step`] until it returns true.
///
/// # Errors
/// [`Pbes2Error::Unsupported`] / [`Pbes2Error::Iterations`] for parameters outside the policy.
pub fn begin_decrypt(
    parameters: &EncryptedPkcs8<'_>,
    passphrase: &[u8],
) -> Result<Pbes2Job, Pbes2Error> {
    let kind = match parameters.prf {
        Prf::Sha384 => HashKind::Sha384,
        Prf::Sha512 => HashKind::Sha512,
        _ => return Err(Pbes2Error::Unsupported),
    };
    let iv: [u8; 16] = parameters
        .iv
        .try_into()
        .map_err(|_| Pbes2Error::Unsupported)?;
    if !parameters.aes256_cbc
        || parameters.salt.is_empty()
        || parameters.salt.len() > MAX_PBKDF2_SALT_BYTES
        || parameters.iterations < MIN_PBKDF2_ITERATIONS
    {
        return Err(Pbes2Error::Unsupported);
    }
    if parameters.iterations > MAX_PBKDF2_ITERATIONS {
        return Err(Pbes2Error::Iterations);
    }
    Ok(Pbes2Job {
        block: Pbkdf2Block::new(kind, passphrase, parameters.salt, parameters.iterations, 1),
        iv,
        ciphertext: parameters.ciphertext.to_vec(),
    })
}

impl Pbes2Job {
    /// Run at most `max_iterations` more PBKDF2 iterations. Returns true when the key is derived.
    pub fn step(&mut self, max_iterations: u32) -> bool {
        self.block.step(max_iterations)
    }

    /// PBKDF2 iterations still to run.
    #[must_use]
    pub const fn remaining_iterations(&self) -> u32 {
        self.block.remaining_iterations()
    }

    /// Derive the AES key and decrypt. Calling it before [`Pbes2Job::step`] returned true is a
    /// programming error and is refused as [`Pbes2Error::Unsupported`].
    ///
    /// # Errors
    /// [`Pbes2Error::Passphrase`] when the padding is wrong (the passphrase is wrong, or the key is
    /// damaged).
    pub fn finish(self) -> Result<SecretBytes, Pbes2Error> {
        let mut key = [0u8; 32];
        if !self.block.finish(&mut key) {
            return Err(Pbes2Error::Unsupported);
        }
        let plain =
            aes256_cbc_decrypt(&key, &self.iv, &self.ciphertext).ok_or(Pbes2Error::Passphrase);
        scrub_slice(&mut key);
        plain
    }
}

/// Decrypt a parsed PBES2 `EncryptedPrivateKeyInfo` with `passphrase`: the plain PKCS#8 DER, all at
/// once. Host tests and the lab build use this; the firmware steps a [`Pbes2Job`] instead.
///
/// # Errors
/// [`Pbes2Error`].
pub fn decrypt_pkcs8(
    parameters: &EncryptedPkcs8<'_>,
    passphrase: &[u8],
) -> Result<SecretBytes, Pbes2Error> {
    let mut job = begin_decrypt(parameters, passphrase)?;
    job.step(u32::MAX);
    job.finish()
}
