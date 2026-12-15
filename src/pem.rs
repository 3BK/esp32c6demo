//! Strict PEM and base64 handling for the enterprise credentials (REQ-ENT-001, REQ-ENT-002).
//!
//! The parser is deliberately unforgiving: anything that is not plain RFC 7468 armour around
//! canonical standard-alphabet base64 is rejected, including legacy `Proc-Type` / `DEK-Info`
//! encrypted PEM headers. There is no need to be lenient: the credentials are produced by a tool
//! once and uploaded once.
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Longest accepted base64 line (RFC 7468 recommends 64, many tools use 76).
const MAX_LINE_BYTES: usize = 128;
use crate::secret::SecretString;

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const TAIL: &str = "-----";

/// Why a PEM text was rejected. Never contains any of the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PemError {
    Empty,
    Armor,
    Label,
    Base64,
    TooManyBlocks,
}

/// One decoded PEM block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PemBlock {
    pub label: String,
    pub der: Vec<u8>,
}

/// True for the bytes that may appear in an uploaded PEM chunk: printable ASCII and the usual
/// white space. Anything else (including non-ASCII bytes and NUL) is rejected at upload time.
#[must_use]
#[allow(clippy::manual_range_contains)]
pub const fn is_pem_text_byte(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r' | b'\t' | b' ') || (byte >= 0x21 && byte <= 0x7e)
}

/// [`normalize_pem`] for a text that contains a private key. It splits on CR and LF directly, so no
/// unscrubbed intermediate copy of the key is made, and the result is a [`SecretString`] sized in
/// advance (the canonical form is never longer than the input plus one newline), so it is built
/// without a reallocation and scrubbed when dropped. The result equals `normalize_pem(raw)`.
#[must_use]
pub fn normalize_pem_secret(raw: &str) -> SecretString {
    let mut out = SecretString::with_capacity(raw.len() + 1);
    for line in raw.split(['\r', '\n']) {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if out.push_within_capacity(line).is_err() || out.push_within_capacity("\n").is_err() {
            // Cannot happen (see above); an empty result is rejected by every validator.
            return SecretString::new();
        }
    }
    out
}

/// Canonical form of an uploaded PEM text: LF line ends, every line trimmed, blank lines removed,
/// one trailing newline. Deterministic, so what is stored can be compared with what was validated.
#[must_use]
pub fn normalize_pem(raw: &str) -> String {
    let unified = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::with_capacity(unified.len() + 1);
    for line in unified.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

const fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict standard-alphabet base64 with canonical padding (no white space, no URL alphabet, no
/// non-zero spare bits).
///
/// # Errors
/// [`PemError::Base64`] for any deviation.
pub fn base64_decode(text: &str) -> Result<Vec<u8>, PemError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(PemError::Base64);
    }
    let groups = bytes.len() / 4;
    let mut out = Vec::with_capacity(groups * 3);
    for (index, group) in bytes.chunks_exact(4).enumerate() {
        let padding = if index + 1 == groups {
            group.iter().rev().take_while(|&&byte| byte == b'=').count()
        } else {
            0
        };
        if padding > 2 {
            return Err(PemError::Base64);
        }
        let mut accumulator: u32 = 0;
        for (position, &byte) in group.iter().enumerate() {
            let value = if position >= 4 - padding {
                0
            } else {
                u32::from(base64_value(byte).ok_or(PemError::Base64)?)
            };
            accumulator = (accumulator << 6) | value;
        }
        let spare_bits = match padding {
            1 => (accumulator >> 6) & 0x3,
            2 => (accumulator >> 12) & 0xf,
            _ => 0,
        };
        if spare_bits != 0 {
            return Err(PemError::Base64);
        }
        let decoded = accumulator.to_be_bytes();
        out.extend_from_slice(&decoded[1..4 - padding]);
    }
    Ok(out)
}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label == label.trim()
        && label
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b' ')
}

/// Decode every PEM block in `pem`. Text outside blocks (other than blank lines) is an error.
///
/// # Errors
/// A [`PemError`] describing the first problem; more than `max_blocks` blocks is
/// [`PemError::TooManyBlocks`].
pub fn parse_blocks(pem: &str, max_blocks: usize) -> Result<Vec<PemBlock>, PemError> {
    let mut blocks: Vec<PemBlock> = Vec::new();
    let mut lines = pem.lines();
    while let Some(line) = lines.next() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let label = line
            .strip_prefix(BEGIN)
            .and_then(|rest| rest.strip_suffix(TAIL))
            .ok_or(PemError::Armor)?;
        if !valid_label(label) {
            return Err(PemError::Label);
        }
        let mut body = String::new();
        let mut closed = false;
        for body_line in lines.by_ref() {
            let body_line = body_line.trim();
            if let Some(end_label) = body_line
                .strip_prefix(END)
                .and_then(|rest| rest.strip_suffix(TAIL))
            {
                if end_label != label {
                    return Err(PemError::Armor);
                }
                closed = true;
                break;
            }
            if body_line.starts_with(TAIL) || body_line.len() > MAX_LINE_BYTES {
                return Err(PemError::Armor);
            }
            body.push_str(body_line);
        }
        if !closed {
            return Err(PemError::Armor);
        }
        let der = base64_decode(&body)?;
        blocks.push(PemBlock {
            label: label.to_string(),
            der,
        });
        if blocks.len() > max_blocks {
            return Err(PemError::TooManyBlocks);
        }
    }
    if blocks.is_empty() {
        return Err(PemError::Empty);
    }
    Ok(blocks)
}

/// Split a normalised PEM text into its first block and the rest (`None` when there is only one
/// block). Used to separate the client (leaf) certificate from the issuing CAs.
#[must_use]
pub fn split_first_block(pem: &str) -> Option<(&str, &str)> {
    let first = pem.find(BEGIN)?;
    let after_first = first + BEGIN.len();
    let second = after_first + pem.get(after_first..)?.find(BEGIN)?;
    Some((pem.get(..second)?, pem.get(second..)?))
}
