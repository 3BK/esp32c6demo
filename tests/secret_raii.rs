//! Unit tests: RAII owners for secrets - scrubbing on every exit path, no reallocation, redaction,
//! constant-time comparison (REQ-RAII-001, REQ-RAII-002).
//!
//! Memory that has been freed cannot be inspected from safe Rust, so what is checked is what can be
//! observed: borrowed buffers are zeroed after their guard is dropped (including during a panic),
//! owned secrets are emptied by `clear`, and the buffer of a secret never moves while it grows.

mod common;

use common::pki;
use esp32c6_embassy_demo::pem::{normalize_pem, normalize_pem_secret};
use esp32c6_embassy_demo::secret::{
    CapacityError, ScrubOnDrop, SecretBuf, SecretBytes, SecretString, scrub_bytes, scrub_slice,
};
use std::panic::{AssertUnwindSafe, catch_unwind};

// --- Borrowed buffers ---------------------------------------------------------------------------------

#[test]
fn req_raii_001_scrub_bytes_zeroes_the_whole_slice() {
    let mut data = *b"correct horse battery staple";
    scrub_bytes(&mut data);
    assert!(data.iter().all(|&byte| byte == 0));
    // An empty slice is fine.
    scrub_bytes(&mut []);
}

#[test]
fn req_raii_001_the_guard_zeroes_its_buffer_when_it_leaves_scope() {
    let mut data = [0xAAu8; 64];
    {
        let guard = ScrubOnDrop::new(&mut data);
        assert!(guard.bytes().iter().all(|&byte| byte == 0xAA));
    }
    assert!(data.iter().all(|&byte| byte == 0));
}

#[test]
fn req_raii_001_the_guard_zeroes_its_buffer_on_an_early_return() {
    fn handle(buffer: &mut [u8], fail: bool) -> Result<usize, ()> {
        let mut guard = ScrubOnDrop::new(buffer);
        guard.bytes_mut()[0] = 0x42;
        if fail {
            return Err(());
        }
        Ok(guard.bytes().len())
    }
    for fail in [false, true] {
        let mut data = [0x55u8; 32];
        let result = handle(&mut data, fail);
        assert_eq!(result.is_err(), fail);
        assert!(data.iter().all(|&byte| byte == 0), "fail={fail}");
    }
}

#[test]
fn req_raii_001_the_guard_zeroes_its_buffer_when_a_panic_unwinds() {
    let mut data = [0x77u8; 48];
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let guard = ScrubOnDrop::new(&mut data);
        assert_eq!(guard.bytes().len(), 48);
        panic!("simulated failure while a secret is in the buffer");
    }));
    assert!(outcome.is_err());
    assert!(data.iter().all(|&byte| byte == 0));
}

// --- SecretString ---------------------------------------------------------------------------------------

#[test]
fn req_raii_001_debug_output_never_shows_the_value() {
    let secret = SecretString::from_text("hunter2-passphrase");
    let rendered = format!("{secret:?}");
    assert!(!rendered.contains("hunter2"), "{rendered}");
    assert!(rendered.contains("redacted"), "{rendered}");
    let buffer = SecretBuf::from_text_nul("hunter2-passphrase");
    assert!(!format!("{buffer:?}").contains("hunter2"));
}

#[test]
fn req_raii_001_clear_empties_the_value_and_keeps_the_allocation() {
    let mut secret = SecretString::from_text("an old passphrase");
    let capacity = secret.capacity();
    assert!(capacity >= 17);
    secret.clear();
    assert!(secret.is_empty());
    assert_eq!(secret.expose(), "");
    assert_eq!(secret.capacity(), capacity);
    // A cleared secret can be used again.
    assert_eq!(secret.push_within_capacity("new"), Ok(()));
    assert_eq!(secret.expose(), "new");
}

#[test]
fn req_raii_001_equality_compares_content_and_length() {
    let a = SecretString::from_text("same-passphrase");
    assert_eq!(a, SecretString::from_text("same-passphrase"));
    assert_ne!(a, SecretString::from_text("same-passphrasf"));
    assert_ne!(a, SecretString::from_text("same-passphras"));
    assert_ne!(a, SecretString::from_text("same-passphrase!"));
    assert_ne!(a, SecretString::new());
    assert_eq!(SecretString::new(), SecretString::default());
    assert!(a.matches("same-passphrase"));
    assert!(!a.matches("same-passphrasf"));
    assert!(!a.matches(""));
}

#[test]
fn req_raii_001_a_clone_is_an_independent_secret() {
    let mut original = SecretString::from_text("shared value");
    let copy = original.clone();
    assert_eq!(copy, original);
    assert_ne!(copy.expose().as_ptr(), original.expose().as_ptr());
    original.clear();
    assert!(original.is_empty());
    assert_eq!(copy.expose(), "shared value");
}

#[test]
fn req_raii_001_trailing_line_ends_are_trimmed_on_the_way_in() {
    assert_eq!(
        SecretString::from_text_trim_end("two words \r\n", &['\r', '\n']).expose(),
        "two words "
    );
    assert_eq!(
        SecretString::from_text_trim_end("\r\n", &['\r', '\n']).expose(),
        ""
    );
    assert_eq!(
        SecretString::from_text_trim_end(" lead", &['\r', '\n']).expose(),
        " lead"
    );
}

// --- No reallocation (a reallocation leaves an unscrubbed copy behind) ---------------------------------

#[test]
fn req_raii_002_a_chunked_upload_never_moves_the_buffer() {
    let max = 2048;
    let mut secret = SecretString::new();
    assert_eq!(secret.append_within("first chunk\n", max), Ok(()));
    let address = secret.expose().as_ptr();
    let capacity = secret.capacity();
    assert!(capacity >= max);
    for _ in 0..20 {
        assert_eq!(secret.append_within(&"A".repeat(100), max), Ok(()));
        assert_eq!(secret.expose().as_ptr(), address);
        assert_eq!(secret.capacity(), capacity);
    }
    assert_eq!(secret.len(), 12 + 2000);
}

#[test]
fn req_raii_002_the_maximum_is_enforced_and_a_refusal_changes_nothing() {
    let mut secret = SecretString::new();
    assert_eq!(secret.append_within(&"B".repeat(10), 16), Ok(()));
    let before = secret.clone();
    assert_eq!(secret.append_within(&"C".repeat(7), 16), Err(CapacityError));
    assert_eq!(secret, before);
    assert_eq!(secret.append_within(&"C".repeat(6), 16), Ok(()));
    assert_eq!(secret.len(), 16);
    assert_eq!(secret.append_within("x", 16), Err(CapacityError));
}

#[test]
fn req_raii_002_push_within_capacity_never_grows() {
    let mut secret = SecretString::with_capacity(8);
    let capacity = secret.capacity();
    assert!(capacity >= 8);
    let full = "z".repeat(capacity);
    assert_eq!(secret.push_within_capacity(&full), Ok(()));
    let address = secret.expose().as_ptr();
    assert_eq!(secret.push_within_capacity("9"), Err(CapacityError));
    assert_eq!(secret.capacity(), capacity);
    assert_eq!(secret.expose().as_ptr(), address);
    assert_eq!(secret.expose(), full);
}

#[test]
fn req_raii_002_a_nul_terminated_buffer_keeps_its_address_when_it_is_moved() {
    // C code is handed a pointer into this buffer; moving the owner must not invalidate it.
    let buffer = SecretBuf::from_text_nul("abc");
    assert_eq!(buffer.as_slice(), b"abc\0");
    assert_eq!(buffer.len(), 4);
    let address = buffer.as_ptr();
    let boxed = Box::new(buffer);
    assert_eq!(boxed.as_ptr(), address);
    let moved = vec![*boxed];
    assert_eq!(moved[0].as_ptr(), address);
}

#[test]
fn req_raii_002_a_read_buffer_starts_zeroed_and_can_be_filled() {
    let mut buffer = SecretBuf::zeroed(16);
    assert!(buffer.as_slice().iter().all(|&byte| byte == 0));
    buffer.as_mut_slice()[..3].copy_from_slice(b"key");
    assert_eq!(&buffer.as_slice()[..3], b"key");
    assert!(!buffer.is_empty());
    assert!(SecretBuf::default().is_empty());
}

// --- PEM normalisation without an unscrubbed copy ---------------------------------------------------------

#[test]
fn req_raii_002_the_secret_normaliser_gives_the_same_text_as_the_plain_one() {
    let messy_key = pki::key_good().replace('\n', "\r\n\r\n");
    let lone_cr = pki::key_good().replace('\n', "\r");
    let no_final_newline = pki::key_good().trim_end().to_string();
    let padded = format!("  \n{}\n  \n", pki::key_good().replace('\n', "  \n  "));
    for text in [
        pki::key_good(),
        messy_key,
        lone_cr,
        no_final_newline,
        padded,
        String::new(),
        "\r\n \r\n".to_string(),
        "single line".to_string(),
    ] {
        let secret = normalize_pem_secret(&text);
        assert_eq!(secret.expose(), normalize_pem(&text), "{text:?}");
    }
}

#[test]
fn req_raii_002_the_secret_normaliser_is_built_in_one_allocation() {
    // Capacity is reserved from the input length, so building the result never reallocates.
    let text = pki::key_good();
    let secret = normalize_pem_secret(&text);
    assert!(secret.capacity() >= secret.len());
    assert!(secret.len() <= text.len() + 1);
}

// --- SecretBytes (the decrypted PKCS#8 key) and the wider scrub helpers (REQ-RAII-001, REQ-RAII-002) --------

#[test]
fn req_raii_001_secret_bytes_never_show_their_value() {
    let secret = SecretBytes::from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let rendered = format!("{secret:?}");
    assert!(
        !rendered.contains("dead") && !rendered.contains("222"),
        "{rendered}"
    );
    assert!(rendered.contains("redacted"), "{rendered}");
}

#[test]
fn req_raii_001_secret_bytes_clear_truncate_and_compare() {
    let mut secret = SecretBytes::from_slice(b"0123456789");
    let capacity = secret.capacity();
    assert_eq!(secret.len(), 10);
    assert!(secret.matches(b"0123456789"));
    assert!(!secret.matches(b"012345678"));
    assert!(!secret.matches(b"0123456780"));
    secret.truncate(4);
    assert_eq!(secret.as_slice(), b"0123");
    secret.truncate(40);
    assert_eq!(
        secret.as_slice(),
        b"0123",
        "truncating beyond the length changes nothing"
    );
    secret.clear();
    assert!(secret.is_empty());
    assert_eq!(
        secret.capacity(),
        capacity,
        "the allocation is kept so the next secret never moves"
    );
    assert_eq!(SecretBytes::new(), SecretBytes::default());
}

#[test]
fn req_raii_002_secret_bytes_never_reallocate_while_they_fill() {
    let mut secret = SecretBytes::with_capacity(64);
    assert_eq!(secret.push_within_capacity(&[1u8; 40]), Ok(()));
    let address = secret.as_slice().as_ptr();
    assert_eq!(secret.push_within_capacity(&[2u8; 24]), Ok(()));
    assert_eq!(secret.as_slice().as_ptr(), address);
    assert_eq!(secret.push_within_capacity(&[3u8; 1]), Err(CapacityError));
    assert_eq!(secret.len(), 64);
}

#[test]
fn req_raii_001_a_clone_of_secret_bytes_is_independent() {
    let mut original = SecretBytes::from_slice(b"shared key bytes");
    let copy = original.clone();
    assert_eq!(copy, original);
    assert_ne!(copy.as_slice().as_ptr(), original.as_slice().as_ptr());
    original.clear();
    assert_eq!(copy.as_slice(), b"shared key bytes");
}

#[test]
fn req_raii_001_scrub_slice_zeroes_words_of_any_size() {
    let mut words = [0xdead_beef_u32; 16];
    scrub_slice(&mut words);
    assert!(words.iter().all(|&word| word == 0));
    let mut wide = [u64::MAX; 8];
    scrub_slice(&mut wide);
    assert!(wide.iter().all(|&word| word == 0));
    let mut bytes = [0xaau8; 3];
    scrub_slice(&mut bytes);
    assert_eq!(bytes, [0, 0, 0]);
    scrub_slice::<u8>(&mut []);
}

#[test]
fn req_raii_002_an_exact_byte_copy_for_c_apis_keeps_its_address() {
    let buffer = SecretBuf::from_bytes(&[1, 2, 3, 4, 5]);
    assert_eq!(buffer.as_slice(), &[1, 2, 3, 4, 5]);
    let address = buffer.as_ptr();
    let moved = Box::new(buffer);
    assert_eq!(moved.as_ptr(), address);
    assert!(SecretBuf::from_bytes(&[]).is_empty());
}
