//! Unit tests: the two-slot flash configuration store that replaces NVS (REQ-STORE-001 to
//! REQ-STORE-004), against a RAM flash that behaves like NOR flash and can lose power at any
//! operation.
mod common;

use common::flash::RamFlash;
use common::vault::FakeVault;
use common::{HTTPS_URL, SSID, locked, locked_enterprise, passphrase, pki};
use embedded_storage::nor_flash::NorFlash;
use esp32c6_embassy_demo::config::{DeviceConfig, ProvisioningState};
use esp32c6_embassy_demo::contract::{STORE_REGION_BYTES, STORE_SLOT_BYTES, STORE_VALID_MARKER};
use esp32c6_embassy_demo::keystore::required_key_protection;
use esp32c6_embassy_demo::kvstore::{
    ConfigStore, Image, ImageStage, StoreError, crc32, load_provisioning, persist_config,
};
use esp32c6_embassy_demo::txn::{KeyValueStore, Transaction};

const BASE: u32 = 0x1000;

fn flash() -> RamFlash {
    RamFlash::new(0x1000 + STORE_REGION_BYTES + 0x1000)
}

fn open(flash: RamFlash) -> ConfigStore<RamFlash> {
    let Ok(store) = ConfigStore::open(flash, BASE) else {
        panic!("the geometry of the RAM flash suits the store");
    };
    store
}

fn personal() -> DeviceConfig {
    let provisioning = locked();
    let Some(config) = provisioning.config() else {
        panic!("a committed device has a configuration");
    };
    config.clone()
}

fn enterprise() -> (DeviceConfig, FakeVault) {
    let (provisioning, vault) = locked_enterprise("wpa3-enterprise");
    let Some(config) = provisioning.config() else {
        panic!("a committed device has a configuration");
    };
    (config.clone(), vault)
}

fn persist(store: &mut ConfigStore<RamFlash>, config: &DeviceConfig) -> Result<(), StoreError> {
    persist_config(store, config, required_key_protection())
}

fn loaded(store: &ConfigStore<RamFlash>) -> esp32c6_embassy_demo::config::Provisioning {
    load_provisioning(store, required_key_protection(), true)
}

fn slot_offset(slot: usize) -> usize {
    BASE as usize + slot * STORE_SLOT_BYTES
}

#[test]
fn req_store_001_an_empty_flash_opens_empty_and_unprovisioned() {
    let store = open(flash());
    assert!(store.image().is_empty());
    let provisioning = loaded(&store);
    assert_eq!(provisioning.state(), ProvisioningState::Unprovisioned);
}

#[test]
fn req_store_001_a_personal_configuration_survives_a_reopen() {
    let config = personal();
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &config), Ok(()));
    let reopened = open(store.into_flash());
    let provisioning = loaded(&reopened);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    assert_eq!(provisioning.config(), Some(&config));
}

#[test]
fn req_store_001_an_enterprise_configuration_holds_neither_the_key_nor_its_passphrase() {
    let (config, _vault) = enterprise();
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &config), Ok(()));
    let chip = store.into_flash();
    let identity = b"device-0001@example.test";
    assert!(
        chip.contains(identity),
        "the identity is public and is stored"
    );
    assert!(
        chip.contains(b"BEGIN CERTIFICATE"),
        "the chain is public and is stored"
    );
    assert!(
        !chip.contains(pki::PASSPHRASE.as_bytes()),
        "the key passphrase must never reach flash"
    );
    let der = common::hex(pki::KEY_GOOD_DER_HEX);
    assert!(
        !chip.contains(&der[10..40]),
        "the plain key must never reach flash"
    );
    assert!(
        !chip.contains(b"ENCRYPTED"),
        "the uploaded PEM must never reach flash"
    );
    let reopened = open(chip);
    let provisioning = loaded(&reopened);
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    assert_eq!(provisioning.config(), Some(&config));
}

#[test]
fn req_store_001_a_dropped_transaction_leaves_the_stage_empty() {
    let stage = ImageStage::new();
    {
        let mut transaction = Transaction::new(&stage);
        assert_eq!(transaction.set_str("wifi_ssid", SSID), Ok(()));
        assert_eq!(transaction.set_raw("ent_chain", b"chain"), Ok(()));
        assert_eq!(stage.snapshot().len(), 2);
    }
    assert!(stage.snapshot().is_empty());
    assert_eq!(stage.set_str("not_a_key", "x"), Err(StoreError::UnknownKey));
}

#[test]
fn req_store_001_the_image_holds_only_known_keys_and_removes_cleanly() {
    let mut image = Image::new();
    assert_eq!(image.set("wifi_ssid", b"lab-ap"), Ok(()));
    assert_eq!(image.get_str("wifi_ssid"), Some("lab-ap"));
    assert_eq!(image.get("telem_url"), None);
    assert_eq!(image.set("nonsense", b"x"), Err(StoreError::UnknownKey));
    image.remove("wifi_ssid");
    image.remove("wifi_ssid");
    image.remove("nonsense");
    assert!(image.is_empty());
    assert_eq!(image.set("wifi_ssid", &[0xff, 0xfe]), Ok(()));
    assert_eq!(
        image.get_str("wifi_ssid"),
        None,
        "bytes that are not UTF-8 are not text"
    );
    assert!(!format!("{image:?}").contains("wifi"));
}

#[test]
fn req_store_002_the_slots_alternate_and_the_newest_valid_one_wins() {
    let first = personal();
    let (second, _vault) = enterprise();
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &first), Ok(()));
    assert_eq!(persist(&mut store, &second), Ok(()));
    assert_eq!(persist(&mut store, &first), Ok(()));
    let chip = store.into_flash();
    // Slot 0 holds the first and the third commit (sequence 3), slot 1 the second (sequence 2).
    assert_eq!(chip.word(slot_offset(0) + 4), 3);
    assert_eq!(chip.word(slot_offset(1) + 4), 2);
    assert_eq!(chip.word(slot_offset(0) + 16), STORE_VALID_MARKER);
    assert_eq!(chip.word(slot_offset(1) + 16), STORE_VALID_MARKER);
    let reopened = open(chip);
    assert_eq!(loaded(&reopened).config(), Some(&first));
}

#[test]
fn req_store_002_a_power_cut_at_every_flash_operation_leaves_the_old_configuration_or_the_new_one()
{
    let old = personal();
    let (new, _vault) = enterprise();
    // Persisting needs three flash operations: erase, write, write the marker. Cut each, tearing it at
    // several points, and one run (operation 3, which never happens) that completes.
    for operation in 0..4usize {
        for torn in [0usize, 4, 20, 200, 4096] {
            let mut store = open(flash());
            assert_eq!(
                persist(&mut store, &old),
                Ok(()),
                "the old configuration is committed first"
            );
            let mut chip = store.into_flash();
            chip.power_cycle();
            chip.fail_at = Some(operation);
            chip.torn_bytes = torn;
            let mut store = open(chip);
            let result = persist(&mut store, &new);
            let mut chip = store.into_flash();
            chip.power_cycle();
            let rebooted = open(chip);
            let provisioning = loaded(&rebooted);
            assert_eq!(
                provisioning.state(),
                ProvisioningState::Locked,
                "op {operation} torn {torn}"
            );
            // Losing power after the whole marker word reached the chip but before the call returned
            // leaves the new configuration valid: the marker is the commit point, and either side of
            // it is a complete configuration.
            let marker_reached = operation == 2 && torn >= 4;
            if operation == 3 {
                assert_eq!(result, Ok(()));
                assert_eq!(provisioning.config(), Some(&new));
            } else {
                assert!(
                    result.is_err(),
                    "op {operation} torn {torn}: the cut must be reported"
                );
                let expected = if marker_reached { &new } else { &old };
                assert_eq!(
                    provisioning.config(),
                    Some(expected),
                    "op {operation} torn {torn}"
                );
            }
        }
    }
}

#[test]
fn req_store_002_a_marker_that_is_only_partly_written_is_not_valid() {
    let old = personal();
    let (new, _vault) = enterprise();
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &old), Ok(()));
    let mut chip = store.into_flash();
    chip.power_cycle();
    // Operation 2 is the marker write: tear it after two of its four bytes.
    chip.fail_at = Some(2);
    chip.torn_bytes = 2;
    let mut store = open(chip);
    assert!(persist(&mut store, &new).is_err());
    let mut chip = store.into_flash();
    chip.power_cycle();
    assert_ne!(chip.word(slot_offset(1) + 16), STORE_VALID_MARKER);
    assert_eq!(loaded(&open(chip)).config(), Some(&old));
}

#[test]
fn req_store_003_a_damaged_slot_is_ignored_and_the_other_one_is_used() {
    let first = personal();
    let (second, _vault) = enterprise();
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &first), Ok(()));
    assert_eq!(persist(&mut store, &second), Ok(()));
    let mut chip = store.into_flash();
    // Flip one bit of the payload of the newest slot (slot 1): its CRC no longer matches.
    chip.data[slot_offset(1) + 20 + 10] ^= 0x01;
    let provisioning = loaded(&open(chip));
    assert_eq!(provisioning.state(), ProvisioningState::Locked);
    assert_eq!(
        provisioning.config(),
        Some(&first),
        "the older valid slot is used"
    );
}

#[test]
fn req_store_003_two_damaged_slots_open_as_an_unprovisioned_device() {
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &personal()), Ok(()));
    let (second, _vault) = enterprise();
    assert_eq!(persist(&mut store, &second), Ok(()));
    let mut chip = store.into_flash();
    chip.data[slot_offset(0) + 20 + 3] ^= 0x80;
    chip.data[slot_offset(1) + 20 + 3] ^= 0x80;
    let store = open(chip);
    assert!(store.image().is_empty());
    assert_eq!(loaded(&store).state(), ProvisioningState::Unprovisioned);
}

#[test]
fn req_store_003_the_crc_is_the_standard_crc32() {
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(&[0u8; 32]), 0x190A_55AD);
}

#[test]
fn req_store_004_erase_all_makes_the_device_unprovisioned() {
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &personal()), Ok(()));
    assert_eq!(loaded(&store).state(), ProvisioningState::Locked);
    assert_eq!(store.erase_all(), Ok(()));
    assert_eq!(loaded(&store).state(), ProvisioningState::Unprovisioned);
    let chip = store.into_flash();
    assert!(
        !chip.contains(passphrase(12).as_bytes()),
        "no passphrase is left in flash"
    );
    assert!(!chip.contains(HTTPS_URL.as_bytes()));
    assert_eq!(
        loaded(&open(chip)).state(),
        ProvisioningState::Unprovisioned
    );
}

#[test]
fn req_store_004_a_flash_that_does_not_suit_the_layout_is_refused() {
    // Misaligned base, and a chip too small for two slots.
    assert!(matches!(
        ConfigStore::open(flash(), BASE + 4),
        Err(StoreError::Geometry)
    ));
    assert!(matches!(
        ConfigStore::open(RamFlash::new(0x4000), BASE),
        Err(StoreError::Geometry)
    ));
    assert_eq!(<RamFlash as NorFlash>::ERASE_SIZE, 4096);
}

#[test]
fn req_store_004_a_flash_error_while_persisting_leaves_the_previous_configuration() {
    let old = personal();
    let (new, _vault) = enterprise();
    let mut store = open(flash());
    assert_eq!(persist(&mut store, &old), Ok(()));
    let mut chip = store.into_flash();
    chip.power_cycle();
    chip.fail_at = Some(0);
    let mut store = open(chip);
    assert_eq!(persist(&mut store, &new), Err(StoreError::Flash));
    // The store in RAM still serves the old configuration without a reboot.
    assert_eq!(loaded(&store).config(), Some(&old));
}
