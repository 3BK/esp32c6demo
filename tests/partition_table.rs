//! Unit tests: finding the two data partitions in the ESP-IDF partition table (REQ-STORE-004). The
//! tables are built here byte by byte in the documented format, including the one `partitions.csv`
//! describes.

use esp32c6_embassy_demo::partition_table::{
    ENTRY_BYTES, PARTITION_TABLE_MAX_BYTES, PartitionTableError, TYPE_DATA, find_partition,
};

fn entry(kind: u8, subtype: u8, offset: u32, size: u32, label: &str) -> Vec<u8> {
    let mut raw = vec![0xAA, 0x50, kind, subtype];
    raw.extend_from_slice(&offset.to_le_bytes());
    raw.extend_from_slice(&size.to_le_bytes());
    let mut name = [0u8; 16];
    name[..label.len()].copy_from_slice(label.as_bytes());
    raw.extend_from_slice(&name);
    raw.extend_from_slice(&0u32.to_le_bytes());
    raw
}

fn md5_entry() -> Vec<u8> {
    let mut raw = vec![0xEB, 0xEB];
    raw.extend_from_slice(&[0xFF; 14]);
    raw.extend_from_slice(&[0x5A; 16]);
    raw
}

/// The table of `partitions.csv`: factory app, app_cfg (16 KiB), kek_slot (4 KiB), MD5, end, padding.
fn project_table() -> Vec<u8> {
    let mut table = Vec::new();
    table.extend(entry(0x00, 0x00, 0x10000, 0x1F_0000, "factory"));
    table.extend(entry(TYPE_DATA, 0x06, 0x20_0000, 0x4000, "app_cfg"));
    table.extend(entry(TYPE_DATA, 0x06, 0x20_4000, 0x1000, "kek_slot"));
    table.extend(md5_entry());
    table.resize(PARTITION_TABLE_MAX_BYTES, 0xFF);
    table
}

#[test]
fn req_store_004_the_project_partitions_are_found() {
    let table = project_table();
    let Ok(Some(config)) = find_partition(&table, "app_cfg") else {
        panic!("app_cfg is in the table");
    };
    assert_eq!((config.kind, config.subtype, config.offset, config.size), (TYPE_DATA, 0x06, 0x20_0000, 0x4000));
    assert_eq!(config.label(), "app_cfg");
    assert_eq!(config.end(), Some(0x20_4000));
    let Ok(Some(handle)) = find_partition(&table, "kek_slot") else {
        panic!("kek_slot is in the table");
    };
    assert_eq!((handle.offset, handle.size), (0x20_4000, 0x1000));
}

#[test]
fn req_store_004_a_missing_partition_is_none_not_an_error() {
    let table = project_table();
    assert_eq!(find_partition(&table, "nvs"), Ok(None));
    assert_eq!(find_partition(&table, ""), Ok(None), "an empty label never matches");
    assert_eq!(find_partition(&table, "app_cf"), Ok(None), "no prefix match");
}

#[test]
fn req_store_004_entries_after_the_end_marker_are_ignored() {
    let mut table = entry(TYPE_DATA, 0x06, 0x20_0000, 0x4000, "app_cfg");
    table.extend([0xFF; ENTRY_BYTES]);
    table.extend(entry(TYPE_DATA, 0x06, 0x30_0000, 0x1000, "kek_slot"));
    assert_eq!(find_partition(&table, "kek_slot"), Ok(None));
}

#[test]
fn req_store_004_a_damaged_table_is_refused_wherever_the_damage_is() {
    let mut damaged = project_table();
    damaged[ENTRY_BYTES * 2] = 0x00; // the magic of the third entry, after app_cfg
    assert_eq!(find_partition(&damaged, "app_cfg"), Err(PartitionTableError::BadEntry));
    let truncated = &project_table()[..ENTRY_BYTES + 10];
    assert_eq!(find_partition(truncated, "kek_slot"), Err(PartitionTableError::Truncated));
}

#[test]
fn req_store_004_a_duplicate_label_is_refused() {
    let mut table = entry(TYPE_DATA, 0x06, 0x20_0000, 0x4000, "app_cfg");
    table.extend(entry(TYPE_DATA, 0x06, 0x30_0000, 0x4000, "app_cfg"));
    table.extend([0xFF; ENTRY_BYTES]);
    assert_eq!(find_partition(&table, "app_cfg"), Err(PartitionTableError::DuplicateLabel));
}

#[test]
fn req_store_004_a_full_table_without_end_marker_and_an_overflowing_entry_are_handled() {
    let table = entry(TYPE_DATA, 0x06, u32::MAX - 1, 0x4000, "app_cfg");
    let Ok(Some(found)) = find_partition(&table, "app_cfg") else {
        panic!("a table that is exactly full is still read");
    };
    assert_eq!(found.end(), None, "offset + size overflows: no end offset");
    let mut bad_label = entry(TYPE_DATA, 0x06, 0x20_0000, 0x4000, "");
    bad_label[12] = 0xFF; // a label that is not UTF-8 matches nothing
    assert_eq!(find_partition(&bad_label, "app_cfg"), Ok(None));
}
