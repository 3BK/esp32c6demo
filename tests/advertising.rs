//! Unit tests: the advertising and scan-response payloads the firmware sends (REQ-GATT-001). The
//! expected bytes were computed independently (Python, from the UUID string and the AD type numbers of
//! the Bluetooth Assigned Numbers).

use esp32c6_embassy_demo::contract::{ADVERTISED_NAME, PROV_SERVICE_UUID};
use esp32c6_embassy_demo::gatt::{
    ADV_PAYLOAD_MAX, encode_advertisement, encode_scan_response, parse_uuid128_le,
};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap_or(0))
        .collect()
}

#[test]
fn req_gatt_001_the_advertisement_carries_the_flags_and_the_service_uuid() {
    let Some(uuid) = parse_uuid128_le(PROV_SERVICE_UUID) else {
        panic!("the contract UUID must parse");
    };
    let (payload, len) = encode_advertisement(&uuid);
    assert_eq!(len, 21);
    assert_eq!(
        payload[..len].to_vec(),
        hex("02010611074b9131c3c9c5cc8f9e45b51f01c2af4f")
    );
    assert!(payload[len..].iter().all(|&b| b == 0));
}

#[test]
fn req_gatt_001_the_scan_response_carries_the_complete_name() {
    let Some((payload, len)) = encode_scan_response(ADVERTISED_NAME) else {
        panic!("the advertised name fits");
    };
    assert_eq!(len, 14);
    assert_eq!(payload[..len].to_vec(), hex("0d09455350333243362d50524f56"));
}

#[test]
fn req_gatt_001_a_name_that_does_not_fit_is_refused() {
    assert!(encode_scan_response("").is_none());
    assert!(encode_scan_response(&"N".repeat(ADV_PAYLOAD_MAX - 2)).is_some());
    assert!(encode_scan_response(&"N".repeat(ADV_PAYLOAD_MAX - 1)).is_none());
}
