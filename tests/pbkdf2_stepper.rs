//! Unit tests: PBKDF2 and the PBES2 decryption in slices, so that the Embassy executor is never
//! blocked by a seconds-long computation (REQ-EMB-001).
//!
//! The expected values come from Python `hashlib.pbkdf2_hmac`, not from this crate.
mod common;

use common::{hex, pki};
use esp32c6_embassy_demo::der::{ParsedPkcs8, parse_encrypted_pkcs8};
use esp32c6_embassy_demo::pbes2::{HashKind, Pbkdf2Block, begin_decrypt, pbkdf2};
use esp32c6_embassy_demo::pem::{normalize_pem, parse_blocks};

const PASSWORD: &[u8] = b"synthetic-test-passphrase-1";
const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const SHA384_1000: &str = "4f7f248235a7b600b44bc0cc8137e169830178e65e9ab143d41b64d95427b105";
const SHA512_1000: &str = "6ffd0ed09a5606e6a400051f3deb5f5c3ab03bb671984bb3320033e3ffb554b9";

fn run_in_slices(kind: HashKind, iterations: u32, slice: u32) -> (Vec<u8>, usize) {
    let mut block = Pbkdf2Block::new(kind, PASSWORD, &SALT, iterations, 1);
    let mut steps = 0;
    while !block.step(slice) {
        steps += 1;
        assert!(steps < 100_000, "the stepper must terminate");
    }
    let mut out = vec![0u8; 32];
    assert!(block.finish(&mut out));
    (out, steps)
}

#[test]
fn req_emb_001_stepping_gives_the_one_shot_result_for_every_slice_size() {
    for (kind, expected) in [
        (HashKind::Sha384, SHA384_1000),
        (HashKind::Sha512, SHA512_1000),
    ] {
        for slice in [1u32, 2, 7, 64, 999, 1000, 5000, u32::MAX] {
            let (out, _) = run_in_slices(kind, 1000, slice);
            assert_eq!(out, hex(expected), "{kind:?} slice {slice}");
        }
        let mut one_shot = vec![0u8; 32];
        pbkdf2(kind, PASSWORD, &SALT, 1000, &mut one_shot);
        assert_eq!(one_shot, hex(expected), "{kind:?} one shot");
    }
}

#[test]
fn req_emb_001_a_step_runs_at_most_the_requested_iterations() {
    let mut block = Pbkdf2Block::new(HashKind::Sha512, PASSWORD, &SALT, 1000, 1);
    assert_eq!(block.remaining_iterations(), 999);
    assert!(!block.is_done());
    assert!(!block.step(64));
    assert_eq!(block.remaining_iterations(), 999 - 64);
    assert!(
        !block.step(0),
        "a zero-iteration step does no work and is not the end"
    );
    assert_eq!(block.remaining_iterations(), 999 - 64);
    assert!(block.step(10_000));
    assert_eq!(block.remaining_iterations(), 0);
    assert!(block.is_done());
}

#[test]
fn req_emb_001_the_work_is_cut_into_the_expected_number_of_slices() {
    let (_, steps) = run_in_slices(HashKind::Sha384, 1000, 64);
    // 999 iterations after the first in slices of 64: fifteen slices leave 39, the sixteenth ends.
    assert_eq!(steps, 15);
    let (_, steps) = run_in_slices(HashKind::Sha384, 1000, 1);
    assert_eq!(steps, 998);
}

#[test]
fn req_emb_001_finishing_early_writes_nothing() {
    let mut block = Pbkdf2Block::new(HashKind::Sha384, PASSWORD, &SALT, 1000, 1);
    block.step(10);
    let mut out = [0x5au8; 32];
    assert!(!block.finish(&mut out));
    assert_eq!(
        out, [0x5au8; 32],
        "an unfinished block must not leak a partial key"
    );
}

#[test]
fn req_emb_001_zero_iterations_count_as_one() {
    let mut block = Pbkdf2Block::new(HashKind::Sha384, b"password", b"salt", 0, 1);
    assert!(block.is_done());
    assert!(block.step(10));
    let mut out = vec![0u8; 32];
    assert!(block.finish(&mut out));
    assert_eq!(
        out,
        hex("c0e14f06e49e32d73f9f52ddf1d0c5c7191609233631dadd76a567db42b78676")
    );
}

#[test]
fn req_emb_001_a_block_beyond_the_first_is_the_next_output_block() {
    // Block 2 of a 64-byte derivation equals bytes 48..64 of the one-shot result (SHA-384, hLen 48).
    let mut whole = vec![0u8; 64];
    pbkdf2(HashKind::Sha384, PASSWORD, &SALT, 50, &mut whole);
    let mut block = Pbkdf2Block::new(HashKind::Sha384, PASSWORD, &SALT, 50, 2);
    block.step(u32::MAX);
    let mut second = vec![0u8; 16];
    assert!(block.finish(&mut second));
    assert_eq!(second, whole[48..64].to_vec());
}

#[test]
fn req_emb_001_the_key_file_decrypts_in_slices_to_the_der_openssl_writes() {
    let pem = normalize_pem(&pki::key_good());
    let Ok(blocks) = parse_blocks(&pem, 1) else {
        panic!("the fixture must parse");
    };
    let Some(ParsedPkcs8::Pbes2(parameters)) = parse_encrypted_pkcs8(&blocks[0].der) else {
        panic!("the fixture is PBES2");
    };
    let Ok(mut job) = begin_decrypt(&parameters, pki::PASSPHRASE.as_bytes()) else {
        panic!("the fixture is within the policy");
    };
    assert_eq!(job.remaining_iterations(), 9_999);
    let mut slices = 0;
    while !job.step(64) {
        slices += 1;
    }
    assert!(
        slices > 100,
        "10 000 iterations in slices of 64 are more than a hundred slices"
    );
    let Ok(der) = job.finish() else {
        panic!("the right passphrase must decrypt");
    };
    assert_eq!(der.as_slice(), hex(pki::KEY_GOOD_DER_HEX).as_slice());
}

#[test]
fn req_emb_001_finishing_a_job_early_is_refused_not_decrypted_with_a_partial_key() {
    let pem = normalize_pem(&pki::key_good());
    let Ok(blocks) = parse_blocks(&pem, 1) else {
        panic!("the fixture must parse");
    };
    let Some(ParsedPkcs8::Pbes2(parameters)) = parse_encrypted_pkcs8(&blocks[0].der) else {
        panic!("the fixture is PBES2");
    };
    let Ok(mut job) = begin_decrypt(&parameters, pki::PASSPHRASE.as_bytes()) else {
        panic!("the fixture is within the policy");
    };
    job.step(10);
    assert!(job.finish().is_err());
}
