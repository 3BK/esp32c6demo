//! Known-answer tests for the software PBES2 decryption in `src/pbes2.rs` (REQ-VAULT-004).
//!
//! Every expected value below was computed by an independent implementation (Python `hashlib`,
//! `hmac`, `cryptography` / OpenSSL 3), not by this crate: SHA-384 / SHA-512 (around every block
//! boundary), HMAC-SHA-384 / -512 (the RFC 4231 cases and a key longer than one block), PBKDF2 (one
//! and several output blocks), the AES-256 inverse cipher (FIPS 197 C.3), AES-256-CBC with PKCS#7
//! padding, and the decryption of the PKCS#8 keys of `common/pki.rs` to the DER that
//! `openssl pkcs8 -nocrypt` writes.

mod common;

use common::{hex, pki};
use esp32c6_embassy_demo::contract::MAX_PBKDF2_ITERATIONS;
use esp32c6_embassy_demo::der::{ParsedPkcs8, Prf, parse_encrypted_pkcs8};
use esp32c6_embassy_demo::pbes2::{
    HashKind, Pbes2Error, aes256_cbc_decrypt, aes256_decrypt_block, decrypt_pkcs8, digest, hmac,
    pbkdf2,
};
use esp32c6_embassy_demo::pem::{normalize_pem, parse_blocks};

fn der_of(pem: &str) -> Vec<u8> {
    let Ok(blocks) = parse_blocks(&normalize_pem(pem), 1) else {
        panic!("the fixture must parse");
    };
    blocks[0].der.clone()
}

fn parameters_of(der: &[u8]) -> esp32c6_embassy_demo::der::EncryptedPkcs8<'_> {
    match parse_encrypted_pkcs8(der) {
        Some(ParsedPkcs8::Pbes2(parameters)) => parameters,
        other => panic!("expected PBES2 parameters, got {other:?}"),
    }
}

// --- SHA-384 and SHA-512 ---------------------------------------------------------------------------------

#[test]
fn req_vault_004_sha384_and_sha512_match_the_reference_at_every_block_boundary() {
    let cases: Vec<(Vec<u8>, &str, &str)> = vec![
        ((0..0_u32).map(|index| u8::try_from(index % 256).unwrap_or(0)).collect::<Vec<u8>>(), "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
        (b"abc".to_vec(), "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu".to_vec(), "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039", "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"),
        (vec![0x61; 111], "3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a", "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2"),
        (vec![0x61; 112], "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd", "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca"),
        (vec![0x61; 113], "1d6bed01626682961b50da078a6b1da707c1da0c8a0a3226f159235bd45ed724a0622fa6f39fd70007a6c72a5cda43ae", "55ddd8ac210a6e18ba1ee055af84c966e0dbff091c43580ae1be703bdb85da31acf6948cf5bd90c55a20e5450f22fb89bd8d0085e39f85a86cc46abbca75e24d"),
        (vec![0x61; 127], "9bd06b1763c2cf7aef40e795dc65bc96d59c41b537f3ad72ebdefd485476b5717c1aeb37c327fe9c1831b12b9efd08ae", "828613968b501dc00a97e08c73b118aa8876c26b8aac93df128502ab360f91bab50a51e088769a5c1eff4782ace147dce3642554199876374291f5d921629502"),
        (vec![0x61; 128], "edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c23d96994f8d1bef760c7e27f3c464d3829f56c0d53808b0b", "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321"),
        (vec![0x61; 129], "39b6f5a7b0e781dbc419f72e49b30eaac10f2c98c4403bc610da31067fd1b48f324138c8615d2b496d08d73d5e865326", "4f681e0bd53cda4b5a2041cc8a06f2eabde44fb16c951fbd5b87702f07aeab611565b19c47fde30587177ebb852e3971bbd8d3fd30da18d71037dfbd98420429"),
        (vec![0x61; 239], "e247c35f4bc1aa38026f8880c8c97305545d00d3f859e00c57d1c1f0a176b3c6b749c4eb081f08bd0fba500969cd056a", "52c853cb8d907f3d4d6b889beb027985d7c273486d75f8baf26f80d24e90c74c6c3de3e22131582380a7d14d43f2941a31385439cd6ddc469f628015e50bf286"),
        (vec![0x61; 240], "4d86957beab348a29180f02d02564ac1d32f5b4c217ece2b038f7c184f0cafc8c8e438eb82aa03796170e0a7ce8c0675", "4c296d90c61052a62ffb1dd196f1b7b09373b1f93e71836baebf89690546b7595684dbe9467a8e484fa0d1094272b4344a7c24f5fee8daedeb0bf549c985ab5f"),
        (vec![0x61; 1000], "f54480689c6b0b11d0303285d9a81b21a93bca6ba5a1b4472765dca4da45ee328082d469c650cd3b61b16d3266ab8ced", "67ba5535a46e3f86dbfbed8cbbaf0125c76ed549ff8b0b9e03e0c88cf90fa634fa7b12b47d77b694de488ace8d9a65967dc96df599727d3292a8d9d447709c97"),
        ((0..768_u32).map(|index| u8::try_from(index % 256).unwrap_or(0)).collect::<Vec<u8>>(), "6bee04118003cf5630ccb22cdb53f78dc079231c7d09209955dfc34234cbab03d41da198e30bf1e77ef8b289ddd794ec", "f1721f49518ee462a3d81def26d81037cd474b4254b85ad7c8f1509594d0177bbb996ee9625813852bacac108c2a72c83a8587050fec1dcda64730d6470953e6"),
    ];
    for (message, sha384, sha512) in cases {
        assert_eq!(
            digest(HashKind::Sha384, &message),
            hex(sha384),
            "sha384 of {} bytes",
            message.len()
        );
        assert_eq!(
            digest(HashKind::Sha512, &message),
            hex(sha512),
            "sha512 of {} bytes",
            message.len()
        );
    }
}

// --- HMAC ----------------------------------------------------------------------------------------------------------

#[test]
fn req_vault_004_hmac_matches_the_reference_including_keys_longer_than_a_block() {
    let cases: Vec<(Vec<u8>, Vec<u8>, &str, &str)> = vec![
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        ),
        (
            vec![0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
        ),
        (
            (0..200_u32)
                .map(|index| u8::try_from(index % 256).unwrap_or(0))
                .collect::<Vec<u8>>(),
            b"abc".repeat(100),
            "424ad12fbfc4571f8c174de26fe2231cd5a1d5e322692623bc8eb30a476a3c97165ab14219eb9ae255b1a058524db081",
            "00993bc05f0f3c75e6bd6c3158789fd160845730e232bb3cc8b40c2a84d872bd0cfe12decd40c2fbad45fc472786430ad383cca36674586e4d8a38a9bc745b21",
        ),
        (
            Vec::new(),
            Vec::new(),
            "6c1f2ee938fad2e24bd91298474382ca218c75db3d83e114b3d4367776d14d3551289e75e8209cd4b792302840234adc",
            "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
        ),
        (
            vec![0x6b; 1],
            vec![0x78; 129],
            "a4947d175ce290cf78899606519932ab7805b293d42b1450835cd1021a13b1eebe4834fe8ab6d3e792efa5544f510c8b",
            "dc2050f2555b1a43244c6d3e763ea824296033a62a905fabae8c0581dce1f2a0af65f32e7210871b796dcc6d1a6c2d6de213fa5d5aa57a912c1dacbcc98472cf",
        ),
    ];
    for (key, message, sha384, sha512) in cases {
        assert_eq!(
            hmac(HashKind::Sha384, &key, &message),
            hex(sha384),
            "hmac-sha384 key {} bytes",
            key.len()
        );
        assert_eq!(
            hmac(HashKind::Sha512, &key, &message),
            hex(sha512),
            "hmac-sha512 key {} bytes",
            key.len()
        );
    }
}

// --- PBKDF2 ----------------------------------------------------------------------------------------------------

#[test]
fn req_vault_004_pbkdf2_matches_the_reference_for_one_and_several_output_blocks() {
    let cases: Vec<(Vec<u8>, Vec<u8>, u32, usize, &str, &str)> = vec![
        (
            b"password".to_vec(),
            b"salt".to_vec(),
            1,
            32,
            "c0e14f06e49e32d73f9f52ddf1d0c5c7191609233631dadd76a567db42b78676",
            "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252",
        ),
        (
            b"password".to_vec(),
            b"salt".to_vec(),
            2,
            32,
            "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4",
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c",
        ),
        (
            b"password".to_vec(),
            b"salt".to_vec(),
            4096,
            32,
            "559726be38db125bc85ed7895f6e3cf574c7a01c080c3447db1e8a76764deb3c",
            "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5",
        ),
        (
            b"passwordPASSWORDpassword".to_vec(),
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt".to_vec(),
            1000,
            64,
            "4ead12bc0677849d57ea9343ad48f11865f6737d8338b0aa63ace945d3719b4d409225e3d6856edd7494becf453cfc5a16142254dae60e4abbf2c40565cc535e",
            "0e28f3efa802a2f0cd3b4ace5e3d9afadb7c2dccc5ef10eedb8a6564dfb0c9a63b6f46b1e150587b9fe7875cfaf999d00b454bb7d74295c60df1bbe5f8f36da1",
        ),
        (
            vec![0x78; 200],
            vec![
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            1000,
            32,
            "f66e7a6011c5ac0197dceafef8d5df566b245ae31dea74335ffcb0e1e7885b00",
            "f1dad5c2597ba1928e43ac5ac6d33d850c11c8dbb87597a15d510abac74874f8",
        ),
        (
            vec![0x70; 1],
            vec![
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
                0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
                0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
            ],
            10,
            100,
            "85b37b786dc69ff5a4c8938bc50daf1b33287bf38eacbd03c6782e3cb6a088f6867c07e881c2a8549820fd89cd538872fe9f776ada026d1d1a82e490732d04f8fdf3f258d3292a37a6aa99d595d978b29c6363577f5bc05b567980a60f3a37fcdd95e378",
            "82859b0795503dae882cb4e49ceef173058a4f597d6001d5f61b1882d917fe4e0a7764fa4854ea9e80b0cf7eb6db20f62fa536b6b0d0d3bdf26ff9b3cc44289b2873956bd67b844065f029a37f58a815b782001688c57f0f60e3539cdc6cf738809a27e6",
        ),
        (
            b"synthetic-test-passphrase-1".to_vec(),
            vec![
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ],
            10000,
            32,
            "40e4aa27bdea42be4246bfcc89af4384615d48c7185375b1b0acdaa94f2b8767",
            "5097d55257b69adee4cbf7b94236eed1994913dd3b32dbb456382eb9acf7d452",
        ),
    ];
    for (password, salt, iterations, length, sha384, sha512) in cases {
        for (kind, expected) in [(HashKind::Sha384, sha384), (HashKind::Sha512, sha512)] {
            let mut out = vec![0u8; length];
            pbkdf2(kind, &password, &salt, iterations, &mut out);
            assert_eq!(
                out,
                hex(expected),
                "{kind:?} {iterations} iterations, {length} bytes"
            );
        }
    }
}

// --- AES-256 -----------------------------------------------------------------------------------------------------

#[test]
fn req_vault_004_the_aes256_inverse_cipher_matches_fips_197_and_the_reference() {
    let cases: Vec<(&str, &str, &str)> = vec![
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            "00112233445566778899aabbccddeeff",
            "8ea2b7ca516745bfeafc49904b496089",
        ),
        (
            "bb34019cd0a9aada0363acc328a6d84c276a784c37a652fd42ca3220b4f9186d",
            "27ca9d35682a13971e8ee184ef150bbd",
            "84e12090316a7261112eb44ac28d2e57",
        ),
        (
            "a0f6cbfae295403fd035afd87fe2cf80d46b9b03f5ab64ed4eb87cad9cbdfca6",
            "fae8e14f5018d68274f8a3e861d4ec20",
            "c0b29e8b70bc5d1d5a8458397fd9fb90",
        ),
    ];
    for (key, plain, cipher) in cases {
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&hex(key));
        let mut block = [0u8; 16];
        block.copy_from_slice(&hex(cipher));
        aes256_decrypt_block(&key_bytes, &mut block);
        assert_eq!(block.to_vec(), hex(plain));
    }
}

#[test]
fn req_vault_004_aes256_cbc_removes_pkcs7_padding_and_matches_the_reference() {
    let mut key = [0u8; 32];
    key.copy_from_slice(&hex(
        "f3fe91c3016b62122c84a16bb3467ba12f974b4149e8ec1c869a5fde65a083a2",
    ));
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&hex("ce97a6a23ffee8a5cef50eb03755ab05"));
    let cases: Vec<(&str, &str)> = vec![
        ("", "346707f5a744cebb293472c71ce3c466"),
        ("10", "681d04fef2c6bf86f793c4939509bb00"),
        (
            "9b01387d327c9d49673505a66c059f",
            "4d524158ec77cf9bb6b6a56366b0ff75",
        ),
        (
            "26e421482707f0d64e2e482652c996a7",
            "b07f40e4b285c764ea7f628e3747eefce9c99a4b08a434e9ee87064683ce071a",
        ),
        (
            "1c2f287143801201351c7f5912902d1b0e",
            "87a84aad8c1e304e60ca7dafd4f9b058f750881a5d1130afad69faa40a7ea21c",
        ),
        (
            "0f9c2e8d0f88f1c3b544c6cf003d3929a666ceb5200515363253b1d0a87484",
            "9285e8fca4f5c994b903fa7d1cabc41b9a6408b486ef13e0a44c2ff486d2229e",
        ),
        (
            "57b9919b8eb2d0786c0c543f688e69387e735b3909f63c7896901b8abd4246d6",
            "c582a8f8c3ade3ce4ee6f67c30f8c43b80a5bd11e6480a1271932c69e9811c2ac0d0556467ee37d8c7749007731318d9",
        ),
        (
            "dce1cc24659708652fa5d07677dd98b6a477d5314f196e4589abe287f25caf65213c800ed5732ee8fa65cf271835a6f7848a5513764f0cf09c6010177e8913f1dce1cc24659708652fa5d07677dd98b6a477d5314f196e4589abe287f25caf65213c800e",
            "1a4df92c7a36a4814609b2083afccdc203230b667d132dcc2bb5fd0a9bdc81cf8654823984fbd6ee8473acbf3a161f6cf2ed2b3df74c2d0be8b7c25ad04376f252c010cc525e40daac8b8c99af4e95a7982eb9172c04bdb4ec077db728c19c740bb56ebae9a606a779c9ca275f33c9d0",
        ),
    ];
    for (plain, cipher) in cases {
        let Some(decrypted) = aes256_cbc_decrypt(&key, &iv, &hex(cipher)) else {
            panic!("{} bytes of ciphertext must decrypt", cipher.len() / 2);
        };
        assert_eq!(decrypted.as_slice(), hex(plain).as_slice());
    }
}

#[test]
fn req_vault_004_aes256_cbc_refuses_bad_lengths_and_bad_padding() {
    let mut key = [0u8; 32];
    key.copy_from_slice(&hex(
        "f3fe91c3016b62122c84a16bb3467ba12f974b4149e8ec1c869a5fde65a083a2",
    ));
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&hex("ce97a6a23ffee8a5cef50eb03755ab05"));
    assert!(aes256_cbc_decrypt(&key, &iv, &[]).is_none());
    assert!(aes256_cbc_decrypt(&key, &iv, &[0u8; 15]).is_none());
    assert!(aes256_cbc_decrypt(&key, &iv, &[0u8; 17]).is_none());
    // The last block of a valid ciphertext, damaged: the padding is wrong.
    assert!(
        aes256_cbc_decrypt(
            &key,
            &iv,
            &hex("b07f40e4b285c764ea7f628e3747eefce9c99a4b08a434e9ee87064683ce074f")
        )
        .is_none()
    );
}

// --- PKCS#8 (the keys of common/pki.rs) ---------------------------------------------------------------

#[test]
fn req_vault_004_the_fixture_keys_decrypt_to_the_der_openssl_writes() {
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "good",
            pki::key_good(),
            "304e020100301006072a8648ce3d020106052b8104002204373035020101043023ff006ff7cfe58862393412f8e00c8b1c4d08b003f6e8fed0429519ea5b7fc0f3ddf7d59dd9f78f67ee26386c770332",
        ),
        (
            "sha512",
            pki::key_sha512(),
            "304e020100301006072a8648ce3d020106052b8104002204373035020101043023ff006ff7cfe58862393412f8e00c8b1c4d08b003f6e8fed0429519ea5b7fc0f3ddf7d59dd9f78f67ee26386c770332",
        ),
        (
            "max iterations (sha512, 20000)",
            pki::key_max_iterations(),
            "304e020100301006072a8648ce3d020106052b8104002204373035020101043023ff006ff7cfe58862393412f8e00c8b1c4d08b003f6e8fed0429519ea5b7fc0f3ddf7d59dd9f78f67ee26386c770332",
        ),
        (
            "with public point",
            pki::key_with_public(),
            "3081b6020100301006072a8648ce3d020106052b8104002204819e30819b020101043023ff006ff7cfe58862393412f8e00c8b1c4d08b003f6e8fed0429519ea5b7fc0f3ddf7d59dd9f78f67ee26386c770332a164036200040ec9725c0b50cdd912e3bf256c225b0b361ee90d33d3561f2519aa82d6ecbcd8d94b7d9b02e76c53040c06e182aac766e87817866ea065c660f1dc58d1034a789bcccf489721b3633a827f28b470083b3f737738c1e6c9fc04c647897c06fe1e",
        ),
        (
            "p256",
            pki::key_p256(),
            "3041020100301306072a8648ce3d020106082a8648ce3d0301070427302502010104206f5aa459134f4b9802b6f7db2a842f777a0c6ec1dd7cd2e1cb47e700f20d211d",
        ),
        (
            "other p384",
            pki::key_other(),
            "304e020100301006072a8648ce3d020106052b8104002204373035020101043099bd3ba6d6e8c932fc057ea4270001feac1fe9f899edabdc0199a648712a408a2ab01cf234da80ce3d06fc7c39dae822",
        ),
    ];
    for (name, pem, expected) in cases {
        let der = der_of(&pem);
        let parameters = parameters_of(&der);
        let Ok(plain) = decrypt_pkcs8(&parameters, pki::PASSPHRASE.as_bytes()) else {
            panic!("{name} must decrypt");
        };
        assert_eq!(plain.as_slice(), hex(expected).as_slice(), "{name}");
    }
    // The RSA key is longer; its length is enough to show the whole decryption worked.
    let der = der_of(&pki::key_rsa());
    let Ok(plain) = decrypt_pkcs8(&parameters_of(&der), pki::PASSPHRASE.as_bytes()) else {
        panic!("the RSA fixture must decrypt");
    };
    assert_eq!(plain.len(), 1220);
}

#[test]
fn req_vault_004_a_wrong_passphrase_is_detected_by_the_padding() {
    let der = der_of(&pki::key_good());
    let parameters = parameters_of(&der);
    let wrong_passphrases: [&[u8]; 4] = [
        b"wrong-passphrase-x",
        b"synthetic-test-passphrase-2",
        b"xxxxxxxx",
        b"Synthetic-test-passphrase-1",
    ];
    for wrong in wrong_passphrases {
        assert_eq!(
            decrypt_pkcs8(&parameters, wrong).err(),
            Some(Pbes2Error::Passphrase)
        );
    }
}

#[test]
fn req_vault_004_parameters_outside_the_policy_are_refused_before_any_work_is_done() {
    // 20001 iterations: refused without running PBKDF2.
    let der = der_of(&pki::key_hostile_iterations());
    let parameters = parameters_of(&der);
    assert_eq!(parameters.iterations, MAX_PBKDF2_ITERATIONS + 1);
    assert_eq!(
        decrypt_pkcs8(&parameters, pki::PASSPHRASE.as_bytes()).err(),
        Some(Pbes2Error::Iterations)
    );
    // 100 iterations, AES-128, PBKDF2-HMAC-SHA-256: not the protection the device accepts.
    for (name, pem) in [
        ("100 iterations", pki::key_low_iterations()),
        ("aes-128", pki::key_aes128()),
        ("hmac-sha256", pki::key_sha256_prf()),
    ] {
        let der = der_of(&pem);
        let parameters = parameters_of(&der);
        assert_eq!(
            decrypt_pkcs8(&parameters, pki::PASSPHRASE.as_bytes()).err(),
            Some(Pbes2Error::Unsupported),
            "{name}"
        );
    }
}

#[test]
fn req_vault_004_the_parameters_of_an_openssl_key_are_read_exactly() {
    let der = der_of(&pki::key_good());
    let parameters = parameters_of(&der);
    assert_eq!(parameters.prf, Prf::Sha384);
    assert_eq!(parameters.iterations, 10_000);
    assert!(parameters.aes256_cbc);
    assert_eq!(parameters.salt.len(), 16);
    assert_eq!(parameters.iv.len(), 16);
    assert_eq!(
        parameters.ciphertext.len(),
        96,
        "80 bytes of DER plus 16 bytes of padding"
    );
    let sha512 = der_of(&pki::key_sha512());
    assert_eq!(parameters_of(&sha512).prf, Prf::Sha512);
}

#[test]
fn req_vault_004_damaged_encrypted_keys_never_panic() {
    let der = der_of(&pki::key_good());
    for cut in 0..der.len() {
        if let Some(ParsedPkcs8::Pbes2(parameters)) = parse_encrypted_pkcs8(&der[..cut]) {
            let _ = decrypt_pkcs8(&parameters, pki::PASSPHRASE.as_bytes());
        }
    }
    for position in (0..der.len()).step_by(5) {
        let mut damaged = der.clone();
        damaged[position] ^= 0xff;
        if let Some(ParsedPkcs8::Pbes2(parameters)) = parse_encrypted_pkcs8(&damaged) {
            // A damaged iteration count may be 20001 or more (refused) or small: both are cheap.
            if parameters.iterations <= 2_000 {
                let _ = decrypt_pkcs8(&parameters, pki::PASSPHRASE.as_bytes());
            }
        }
    }
}
