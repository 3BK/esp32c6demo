//! Unit tests: the hardware-rooted vault - a KEK derived by the HMAC peripheral from an eFuse key and
//! a random handle, AES-256-GCM, one encryption per KEK (REQ-VAULT-001, REQ-VAULT-002, REQ-VAULT-006,
//! REQ-VAULT-007). The three hardware pieces are test doubles; the AES-GCM is the real crate.
//!
//! The known answers were produced by `scripts/vault_reference.py` with the `cryptography` package, an
//! independent implementation: they check what is fed to the root key, how the KEK is cut and which
//! AEAD, nonce and associated data are used.
mod common;

use std::cell::RefCell;
use std::rc::Rc;

use common::{enterprise_ready, hex, pki, sealed_record, stage_enterprise};
use esp32c6_embassy_demo::config::ProvisioningState;
use esp32c6_embassy_demo::contract::{KEK_DERIVATION_LABEL, KEK_HANDLE_BYTES, VAULT_IV_BYTES};
use esp32c6_embassy_demo::hmac_vault::{Entropy, HandleSlot, HmacVault, RootKey};
use esp32c6_embassy_demo::pbes2::{HashKind, hmac};
use esp32c6_embassy_demo::vault::{KeyVault, VaultError, open_enterprise_key};

const KAT_CIPHERTEXT_HEX: &str = "a62109d3fe14a46307985ca341b2707457b9eb22dd2a1b1a111fdeb8b6dcc9ced8c9e3abf26a8dba160d1f308908226133e280";
const KAT_TAG_HEX: &str = "34124e07a79bc4d28996edbafee25714";
const PLAINTEXT: &[u8] = b"synthetic key bytes for the vault known-answer test";

// --- test doubles for the hardware ------------------------------------------------------------------

struct RootState {
    key: [u8; 32],
    available: bool,
    inputs: Vec<Vec<u8>>,
}

/// HMAC-SHA-512 under a fixed key, cut to 32 bytes: a stand-in for the HMAC peripheral. Shared, so a
/// test can look at what the vault asked and model a reboot over the same eFuse key.
#[derive(Clone)]
struct SoftRoot(Rc<RefCell<RootState>>);

impl SoftRoot {
    fn new(key: u8) -> Self {
        Self(Rc::new(RefCell::new(RootState {
            key: [key; 32],
            available: true,
            inputs: Vec::new(),
        })))
    }
}

impl RootKey for SoftRoot {
    fn available(&mut self) -> bool {
        self.0.borrow().available
    }

    fn derive(&mut self, message: &[u8]) -> Result<[u8; 32], VaultError> {
        let mut state = self.0.borrow_mut();
        if !state.available {
            return Err(VaultError::Unavailable);
        }
        state.inputs.push(message.to_vec());
        let full = hmac(HashKind::Sha512, &state.key, message);
        let mut out = [0u8; 32];
        out.copy_from_slice(&full[..32]);
        Ok(out)
    }
}

#[derive(Default)]
struct SlotState {
    handle: Option<[u8; KEK_HANDLE_BYTES]>,
    stores: u32,
    erases: u32,
    fail_store: bool,
}

/// The flash sector that holds the committed handle, in RAM and shared (it survives a "reboot").
#[derive(Clone, Default)]
struct MemSlot(Rc<RefCell<SlotState>>);

impl HandleSlot for MemSlot {
    fn load(&mut self) -> Result<Option<[u8; KEK_HANDLE_BYTES]>, VaultError> {
        Ok(self.0.borrow().handle)
    }

    fn store(&mut self, handle: &[u8; KEK_HANDLE_BYTES]) -> Result<(), VaultError> {
        let mut state = self.0.borrow_mut();
        if state.fail_store {
            return Err(VaultError::Failed);
        }
        state.stores += 1;
        state.handle = Some(*handle);
        Ok(())
    }

    fn erase(&mut self) -> Result<(), VaultError> {
        let mut state = self.0.borrow_mut();
        state.erases += 1;
        state.handle = None;
        Ok(())
    }
}

/// Scripted chunks first (the handle, then the nonce), then a counter pattern that never repeats within
/// a run.
struct ScriptedEntropy {
    script: Vec<Vec<u8>>,
    counter: u8,
}

impl ScriptedEntropy {
    fn known_answer() -> Self {
        Self {
            script: vec![vec![0x11; KEK_HANDLE_BYTES], vec![0x22; VAULT_IV_BYTES]],
            counter: 0,
        }
    }

    fn counting(start: u8) -> Self {
        Self {
            script: Vec::new(),
            counter: start,
        }
    }
}

impl Entropy for ScriptedEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), VaultError> {
        if !self.script.is_empty() {
            let chunk = self.script.remove(0);
            assert_eq!(
                chunk.len(),
                out.len(),
                "the vault asked for an unexpected amount of entropy"
            );
            out.copy_from_slice(&chunk);
            return Ok(());
        }
        for byte in out.iter_mut() {
            self.counter = self.counter.wrapping_add(1);
            *byte = self.counter;
        }
        Ok(())
    }
}

type TestVault = HmacVault<SoftRoot, MemSlot, ScriptedEntropy>;

/// The eFuse key and the flash slot: what outlives a reboot.
struct Device {
    root: SoftRoot,
    slot: MemSlot,
}

impl Device {
    fn new() -> Self {
        Self {
            root: SoftRoot::new(0x42),
            slot: MemSlot::default(),
        }
    }

    /// A vault as it is after a (re)boot: no RAM state, the same eFuse key and flash.
    fn boot(&self, entropy: ScriptedEntropy) -> TestVault {
        HmacVault::new(self.root.clone(), self.slot.clone(), entropy)
    }

    fn stores(&self) -> u32 {
        self.slot.0.borrow().stores
    }

    fn erases(&self) -> u32 {
        self.slot.0.borrow().erases
    }

    fn handle(&self) -> Option<[u8; KEK_HANDLE_BYTES]> {
        self.slot.0.borrow().handle
    }
}

fn sealed_vault() -> (Device, TestVault, esp32c6_embassy_demo::vault::Sealed) {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::known_answer());
    assert_eq!(vault.generate_kek(), Ok(()));
    let Ok(sealed) = vault.seal(PLAINTEXT) else {
        panic!("the vault must seal");
    };
    (device, vault, sealed)
}

// --- REQ-VAULT-007 ---------------------------------------------------------------------------------------

#[test]
fn req_vault_007_the_known_answer_matches_the_independent_implementation() {
    let (device, _vault, sealed) = sealed_vault();
    assert_eq!(sealed.iv, [0x22; VAULT_IV_BYTES]);
    assert_eq!(sealed.ciphertext, hex(KAT_CIPHERTEXT_HEX));
    assert_eq!(sealed.tag.to_vec(), hex(KAT_TAG_HEX));
    // The root key was asked for exactly label || handle, once.
    let inputs = device.root.0.borrow().inputs.clone();
    let mut expected = KEK_DERIVATION_LABEL.to_vec();
    expected.extend_from_slice(&[0x11; KEK_HANDLE_BYTES]);
    assert_eq!(inputs, vec![expected]);
}

#[test]
fn req_vault_007_the_handle_reaches_flash_only_when_the_kek_has_encrypted() {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::known_answer());
    assert_eq!(vault.generate_kek(), Ok(()));
    assert_eq!(
        device.stores(),
        0,
        "a connection that never commits costs no flash write"
    );
    assert_eq!(device.handle(), None);
    assert!(vault.seal(PLAINTEXT).is_ok());
    assert_eq!(device.stores(), 1);
    assert_eq!(device.handle(), Some([0x11; KEK_HANDLE_BYTES]));
}

#[test]
fn req_vault_007_a_kek_is_made_once_and_encrypts_once() {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(vault.seal(PLAINTEXT).err(), Some(VaultError::KekMissing));
    assert_eq!(vault.generate_kek(), Ok(()));
    assert_eq!(vault.generate_kek(), Err(VaultError::KekExists));
    assert!(vault.seal(PLAINTEXT).is_ok());
    assert_eq!(
        vault.seal(b"another plaintext").err(),
        Some(VaultError::KekUsed)
    );
    // The KEK of a committed personality still blocks a second kek-init.
    assert_eq!(vault.generate_kek(), Err(VaultError::KekExists));
}

#[test]
fn req_vault_007_a_sealed_record_opens_after_a_reboot_from_the_flash_handle() {
    let (device, _vault, sealed) = sealed_vault();
    let mut rebooted = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(rebooted.kek_present(), Ok(true));
    let Ok(plain) = rebooted.open(&sealed.iv, &sealed.ciphertext, &sealed.tag) else {
        panic!("the handle in flash derives the same KEK");
    };
    assert_eq!(plain.as_slice(), PLAINTEXT);
}

#[test]
fn req_vault_007_any_changed_byte_of_the_record_is_refused() {
    let (device, _vault, sealed) = sealed_vault();
    let mut rebooted = device.boot(ScriptedEntropy::counting(0));
    for index in 0..sealed.ciphertext.len() {
        let mut damaged = sealed.ciphertext.clone();
        damaged[index] ^= 0x01;
        assert_eq!(
            rebooted.open(&sealed.iv, &damaged, &sealed.tag).err(),
            Some(VaultError::Authentication),
            "ciphertext byte {index}"
        );
    }
    for index in 0..sealed.iv.len() {
        let mut iv = sealed.iv;
        iv[index] ^= 0x80;
        assert_eq!(
            rebooted.open(&iv, &sealed.ciphertext, &sealed.tag).err(),
            Some(VaultError::Authentication)
        );
    }
    for index in 0..sealed.tag.len() {
        let mut tag = sealed.tag;
        tag[index] ^= 0x01;
        assert_eq!(
            rebooted.open(&sealed.iv, &sealed.ciphertext, &tag).err(),
            Some(VaultError::Authentication)
        );
    }
}

#[test]
fn req_vault_007_another_efuse_key_or_another_handle_cannot_open_the_record() {
    let (device, _vault, sealed) = sealed_vault();
    // The same flash on a board with a different eFuse key.
    let other_board = Device {
        root: SoftRoot::new(0x43),
        slot: device.slot.clone(),
    };
    let mut vault = other_board.boot(ScriptedEntropy::counting(0));
    assert_eq!(
        vault
            .open(&sealed.iv, &sealed.ciphertext, &sealed.tag)
            .err(),
        Some(VaultError::Authentication)
    );
    // The same board with a different handle in the slot.
    device.slot.0.borrow_mut().handle = Some([0x12; KEK_HANDLE_BYTES]);
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(
        vault
            .open(&sealed.iv, &sealed.ciphertext, &sealed.tag)
            .err(),
        Some(VaultError::Authentication)
    );
}

#[test]
fn req_vault_007_each_commit_has_its_own_kek_and_its_own_iv() {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    let mut handles = Vec::new();
    let mut ivs = Vec::new();
    for _ in 0..3 {
        assert_eq!(vault.generate_kek(), Ok(()));
        let Ok(sealed) = vault.seal(PLAINTEXT) else {
            panic!("the vault must seal");
        };
        handles.push(device.handle());
        ivs.push(sealed.iv);
        assert_eq!(vault.clear_kek(), Ok(()));
    }
    for index in 0..3 {
        for other in index + 1..3 {
            assert_ne!(handles[index], handles[other], "the handles differ");
            assert_ne!(ivs[index], ivs[other], "the IVs differ");
        }
    }
    let inputs = device.root.0.borrow().inputs.clone();
    assert_eq!(inputs.len(), 3);
    assert!(
        inputs.windows(2).all(|pair| pair[0] != pair[1]),
        "a different KEK was derived each time"
    );
}

#[test]
fn req_vault_007_a_slot_that_cannot_be_written_fails_the_seal_and_consumes_the_kek() {
    let device = Device::new();
    device.slot.0.borrow_mut().fail_store = true;
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(vault.generate_kek(), Ok(()));
    assert_eq!(vault.seal(PLAINTEXT).err(), Some(VaultError::Failed));
    assert_eq!(
        vault.seal(PLAINTEXT).err(),
        Some(VaultError::KekUsed),
        "the KEK must not be reused after a failed seal"
    );
    assert_eq!(device.handle(), None);
}

#[test]
fn req_vault_007_without_the_efuse_key_every_service_is_unavailable_but_a_reset_is_not_blocked() {
    let device = Device::new();
    device.root.0.borrow_mut().available = false;
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(vault.kek_present(), Err(VaultError::Unavailable));
    assert_eq!(vault.generate_kek(), Err(VaultError::Unavailable));
    assert_eq!(vault.seal(PLAINTEXT).err(), Some(VaultError::Unavailable));
    assert_eq!(
        vault.open(&[0; VAULT_IV_BYTES], &[0; 8], &[0; 16]).err(),
        Some(VaultError::Unavailable)
    );
    assert_eq!(
        vault.clear_kek(),
        Ok(()),
        "a personality reset must work on a board without the key"
    );
}

#[test]
fn req_vault_001_kek_present_reports_the_handle_not_the_key() {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(vault.kek_present(), Ok(false));
    assert_eq!(vault.generate_kek(), Ok(()));
    assert_eq!(
        vault.kek_present(),
        Ok(true),
        "a KEK of this connection counts"
    );
    let mut rebooted = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(
        rebooted.kek_present(),
        Ok(false),
        "RAM is gone and nothing was committed"
    );
}

// --- REQ-VAULT-002, REQ-VAULT-006 -------------------------------------------------------------------------

#[test]
fn req_vault_002_clearing_when_there_is_nothing_in_flash_costs_no_flash_cycle() {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    assert_eq!(vault.clear_kek(), Ok(()));
    assert_eq!(vault.generate_kek(), Ok(()));
    assert_eq!(vault.clear_kek(), Ok(()));
    assert_eq!(
        device.erases(),
        0,
        "a connection that ends without a commit must not erase a sector"
    );
    assert_eq!(vault.kek_present(), Ok(false));
}

#[test]
fn req_vault_006_clearing_the_kek_erases_the_handle_and_the_record_can_never_be_opened_again() {
    let (device, mut vault, sealed) = sealed_vault();
    assert_eq!(vault.clear_kek(), Ok(()));
    assert_eq!(device.erases(), 1);
    assert_eq!(device.handle(), None);
    assert_eq!(
        vault
            .open(&sealed.iv, &sealed.ciphertext, &sealed.tag)
            .err(),
        Some(VaultError::KekMissing)
    );
    // A new personality has a new handle, so it does not open the old record either.
    assert_eq!(vault.generate_kek(), Ok(()));
    assert_eq!(
        vault
            .open(&sealed.iv, &sealed.ciphertext, &sealed.tag)
            .err(),
        Some(VaultError::Authentication)
    );
}

// --- the whole enterprise flow on this vault ---------------------------------------------------------------

#[test]
fn req_vault_007_the_whole_enterprise_flow_runs_on_the_hardware_vault() {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    let mut provisioning = enterprise_ready();
    assert_eq!(provisioning.init_kek(&mut vault), Ok(()));
    stage_enterprise(&mut provisioning, "wpa3-enterprise");
    let result = provisioning.commit_with_vault(&mut vault, |_| Ok::<(), ()>(()));
    assert_eq!(result, Ok(()));
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    assert_eq!(device.stores(), 1);
    // A boot: new vault object, same flash. The record opens to the DER OpenSSL writes for the key.
    let record = sealed_record(&provisioning);
    let mut rebooted = device.boot(ScriptedEntropy::counting(100));
    assert!(provisioning.verify_vault(&mut rebooted));
    let Ok(der) = open_enterprise_key(&mut rebooted, &record) else {
        panic!("the record must open after a reboot");
    };
    assert_eq!(der.as_slice(), hex(pki::KEY_GOOD_DER_HEX).as_slice());
    // The personality reset destroys the handle: the same record then faults the device.
    assert_eq!(rebooted.clear_kek(), Ok(()));
    provisioning.wipe();
    assert!(open_enterprise_key(&mut rebooted, &record).is_err());
}

#[test]
fn req_vault_007_a_failed_persist_destroys_the_handle_that_was_written() {
    let device = Device::new();
    let mut vault = device.boot(ScriptedEntropy::counting(0));
    let mut provisioning = enterprise_ready();
    assert_eq!(provisioning.init_kek(&mut vault), Ok(()));
    stage_enterprise(&mut provisioning, "wpa2-enterprise");
    let result =
        provisioning.commit_with_vault(&mut vault, |_| Err::<(), &str>("flash write failed"));
    assert!(result.is_err());
    assert_eq!(
        device.stores(),
        1,
        "the handle was written when the KEK encrypted"
    );
    assert_eq!(
        device.handle(),
        None,
        "and erased when the commit failed: no KEK outlives its commit"
    );
    assert!(!provisioning.kek_ready());
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

// --- the handle sector on flash (REQ-VAULT-007) ---------------------------------------------------------

use common::flash::RamFlash;
use esp32c6_embassy_demo::hmac_vault::{FlashHandleSlot, SLOT_BYTES, SLOT_MARKER};

fn slot() -> FlashHandleSlot<RamFlash> {
    let Ok(slot) = FlashHandleSlot::new(RamFlash::new(0x3000), 0x1000) else {
        panic!("the RAM flash suits the slot");
    };
    slot
}

#[test]
fn req_vault_007_a_blank_sector_holds_no_handle_and_a_stored_handle_is_read_back() {
    let mut slot = slot();
    assert_eq!(slot.load(), Ok(None));
    let handle = [0x5a; KEK_HANDLE_BYTES];
    assert_eq!(slot.store(&handle), Ok(()));
    assert_eq!(slot.load(), Ok(Some(handle)));
    // Storing again replaces it (the sector is erased first).
    let other = [0xa5; KEK_HANDLE_BYTES];
    assert_eq!(slot.store(&other), Ok(()));
    assert_eq!(slot.load(), Ok(Some(other)));
}

#[test]
fn req_vault_007_erasing_the_sector_destroys_the_handle() {
    let mut slot = slot();
    assert_eq!(slot.store(&[0x5a; KEK_HANDLE_BYTES]), Ok(()));
    assert_eq!(slot.erase(), Ok(()));
    assert_eq!(slot.load(), Ok(None));
    let chip = slot.into_flash();
    assert!(
        !chip.contains(&[0x5a; 8]),
        "no part of the handle is left in the chip"
    );
}

#[test]
fn req_vault_007_a_torn_or_damaged_sector_holds_no_handle() {
    // Power lost after the handle but before the marker: operations are erase (0), body (1), marker (2).
    for (operation, torn) in [(0usize, 0usize), (1, 4), (1, 20), (2, 0), (2, 2)] {
        let mut slot =
            FlashHandleSlot::new(RamFlash::new(0x3000).failing_at(operation, torn), 0x1000)
                .unwrap_or_else(|_| panic!("the RAM flash suits the slot"));
        assert!(
            slot.store(&[0x77; KEK_HANDLE_BYTES]).is_err(),
            "op {operation} torn {torn}"
        );
        let mut chip = slot.into_flash();
        chip.power_cycle();
        let mut rebooted = FlashHandleSlot::new(chip, 0x1000).unwrap_or_else(|_| panic!("suits"));
        assert_eq!(rebooted.load(), Ok(None), "op {operation} torn {torn}");
    }
    // A bit flipped in a good sector.
    let mut slot = slot();
    assert_eq!(slot.store(&[0x77; KEK_HANDLE_BYTES]), Ok(()));
    let mut chip = slot.into_flash();
    chip.data[0x1000 + 10] ^= 0x01;
    let mut damaged = FlashHandleSlot::new(chip, 0x1000).unwrap_or_else(|_| panic!("suits"));
    assert_eq!(damaged.load(), Ok(None));
    assert_eq!(SLOT_BYTES, 44);
    assert_eq!(SLOT_MARKER, 0x600D_C0DE);
}

#[test]
fn req_vault_007_the_slot_needs_a_sector_aligned_base() {
    assert!(FlashHandleSlot::new(RamFlash::new(0x3000), 0x1004).is_err());
}

#[test]
fn req_vault_007_the_hardware_vault_works_over_the_flash_slot() {
    let flash = RamFlash::new(0x3000);
    let Ok(flash_slot) = FlashHandleSlot::new(flash, 0x1000) else {
        panic!("the RAM flash suits the slot");
    };
    let root = SoftRoot::new(0x42);
    let mut vault = HmacVault::new(root, flash_slot, ScriptedEntropy::known_answer());
    assert_eq!(vault.generate_kek(), Ok(()));
    let Ok(sealed) = vault.seal(PLAINTEXT) else {
        panic!("the vault must seal");
    };
    assert_eq!(sealed.ciphertext, hex(KAT_CIPHERTEXT_HEX));
    assert_eq!(vault.kek_present(), Ok(true));
    assert_eq!(vault.clear_kek(), Ok(()));
    assert_eq!(vault.kek_present(), Ok(false));
}
