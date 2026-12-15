//! Unit tests: task liveness for the watchdog supervisor (REQ-EMB-004) and the wall clock over the
//! monotonic Embassy timer (REQ-EMB-005).
use esp32c6_embassy_demo::clock::{Clock, NTP_TO_UNIX_SECONDS, ntp_to_unix};
use esp32c6_embassy_demo::contract::{
    LIVENESS_DEADLINE_MS, NTP_RESYNC_SECONDS, SUPERVISOR_PERIOD_MS, WATCHDOG_TIMEOUT_MS,
};
use esp32c6_embassy_demo::watchdog::{Liveness, Task, Verdict};

#[test]
fn req_emb_004_every_task_gets_one_deadline_to_report_for_the_first_time() {
    let liveness = Liveness::with_deadline(1_000, 5_000);
    assert_eq!(liveness.check(1_000), Verdict::Healthy);
    assert_eq!(
        liveness.check(6_000),
        Verdict::Healthy,
        "silent for exactly the deadline is still alive"
    );
    assert_eq!(liveness.check(6_001), Verdict::Stuck(Task::Control));
}

#[test]
fn req_emb_004_one_silent_task_stops_the_watchdog_from_being_fed() {
    let mut liveness = Liveness::with_deadline(0, 5_000);
    for task in Task::ALL {
        liveness.beat(task, 4_000);
    }
    assert!(liveness.check(8_000).may_feed());
    // The BLE task stops reporting; the others carry on.
    for now in [6_000u64, 8_000, 9_001] {
        for task in Task::ALL {
            if task != Task::Ble {
                liveness.beat(task, now);
            }
        }
    }
    assert_eq!(liveness.check(9_001), Verdict::Stuck(Task::Ble));
    assert!(!liveness.check(9_001).may_feed());
}

#[test]
fn req_emb_004_a_task_that_reports_again_is_alive_again() {
    let mut liveness = Liveness::with_deadline(0, 1_000);
    assert_eq!(liveness.check(2_000), Verdict::Stuck(Task::Control));
    for task in Task::ALL {
        liveness.beat(task, 2_000);
    }
    assert_eq!(liveness.check(2_500), Verdict::Healthy);
}

#[test]
fn req_emb_004_the_first_silent_task_is_the_one_named() {
    let mut liveness = Liveness::with_deadline(0, 100);
    liveness.beat(Task::Control, 500);
    liveness.beat(Task::Ble, 500);
    // Wifi, Telemetry and Hmi are all silent; the first in the fixed order is named.
    assert_eq!(liveness.check(550), Verdict::Stuck(Task::Wifi));
    for task in Task::ALL {
        assert!(!task.name().is_empty());
    }
}

#[test]
fn req_emb_004_a_clock_that_runs_backwards_or_a_huge_uptime_cannot_panic() {
    let mut liveness = Liveness::with_deadline(10_000, 5_000);
    assert_eq!(
        liveness.check(0),
        Verdict::Healthy,
        "now before the last report is not silence"
    );
    liveness.beat(Task::Hmi, u64::MAX);
    let _ = liveness.check(u64::MAX);
}

#[test]
fn req_emb_004_the_timing_constants_are_consistent() {
    // The supervisor must look more often than the deadline, and the hardware watchdog must outlast the
    // deadline plus one supervisor period, so a task that is merely late does not reset the chip.
    assert!(u64::from(SUPERVISOR_PERIOD_MS) < LIVENESS_DEADLINE_MS);
    assert!(
        u64::from(WATCHDOG_TIMEOUT_MS) >= LIVENESS_DEADLINE_MS + u64::from(SUPERVISOR_PERIOD_MS)
    );
    assert_eq!(
        Liveness::new(0),
        Liveness::with_deadline(0, LIVENESS_DEADLINE_MS)
    );
}

#[test]
fn req_emb_005_a_clock_that_has_not_been_set_has_no_time() {
    let clock = Clock::new();
    assert!(!clock.is_synced());
    assert_eq!(clock.unix_seconds(123_456), None);
    assert!(clock.needs_sync(0));
    assert_eq!(Clock::default(), clock);
}

#[test]
fn req_emb_005_the_clock_follows_the_monotonic_timer_after_it_is_set() {
    let mut clock = Clock::new();
    assert!(clock.set(1_800_000_000, 5_000));
    assert!(clock.is_synced());
    assert_eq!(clock.unix_seconds(5_000), Some(1_800_000_000));
    assert_eq!(clock.unix_seconds(65_000), Some(1_800_000_060));
    assert_eq!(
        clock.unix_seconds(65_999),
        Some(1_800_000_060),
        "whole seconds, rounded down"
    );
    // A second answer moves the offset: the clock is re-set, not stepped.
    assert!(clock.set(1_800_000_100, 70_000));
    assert_eq!(clock.unix_seconds(70_000), Some(1_800_000_100));
}

#[test]
fn req_emb_005_an_implausible_answer_does_not_set_the_clock() {
    let mut clock = Clock::new();
    for answer in [0u64, 1, 86_400, 1_577_836_799] {
        assert!(!clock.set(answer, 1_000), "{answer}");
        assert!(!clock.is_synced());
    }
    assert!(clock.set(1_577_836_800, 1_000));
}

#[test]
fn req_emb_005_the_clock_asks_to_be_set_again_after_an_hour() {
    let mut clock = Clock::new();
    assert!(clock.set(1_800_000_000, 0));
    assert!(!clock.needs_sync(NTP_RESYNC_SECONDS * 1000 - 1));
    assert!(clock.needs_sync(NTP_RESYNC_SECONDS * 1000));
}

#[test]
fn req_emb_005_ntp_time_is_converted_to_unix_time() {
    assert_eq!(NTP_TO_UNIX_SECONDS, 2_208_988_800);
    assert_eq!(ntp_to_unix(2_208_988_800), Some(0));
    assert_eq!(
        ntp_to_unix(2_208_988_800 + 1_800_000_000),
        Some(1_800_000_000)
    );
    assert_eq!(ntp_to_unix(100), None);
}

// --- SNTP codec (REQ-EMB-005) -------------------------------------------------------------------------

use esp32c6_embassy_demo::clock::{SNTP_PACKET_BYTES, build_sntp_request, parse_sntp_response};

fn answer(first: u8, stratum: u8, ntp_seconds: u32) -> Vec<u8> {
    let mut packet = vec![0u8; SNTP_PACKET_BYTES];
    packet[0] = first;
    packet[1] = stratum;
    packet[40..44].copy_from_slice(&ntp_seconds.to_be_bytes());
    packet
}

const SERVER_V4: u8 = 0b00_100_100; // leap 0, version 4, mode 4 (server)

#[test]
fn req_emb_005_the_sntp_request_is_a_version_4_client_packet() {
    let request = build_sntp_request();
    assert_eq!(request.len(), 48);
    assert_eq!(request[0], 0x23, "leap 0, version 4, mode 3");
    assert!(request[1..].iter().all(|&byte| byte == 0));
}

#[test]
fn req_emb_005_a_good_answer_gives_the_unix_time() {
    // 2027-01-15 00:00:00 UTC is Unix 1_799_971_200 and NTP 4_008_960_000 (both checked with Python).
    let ntp: u32 = 4_008_960_000;
    assert_eq!(
        parse_sntp_response(&answer(SERVER_V4, 2, ntp)),
        Some(1_799_971_200)
    );
    assert_eq!(
        parse_sntp_response(&answer(0b00_011_100, 1, ntp)),
        Some(1_799_971_200),
        "version 3 is accepted"
    );
}

#[test]
fn req_emb_005_an_answer_that_cannot_be_trusted_is_refused() {
    let ntp: u32 = 4_008_960_000;
    let good = answer(SERVER_V4, 2, ntp);
    assert!(parse_sntp_response(&good[..47]).is_none(), "too short");
    assert!(
        parse_sntp_response(&answer(0b00_100_011, 2, ntp)).is_none(),
        "a client packet, not an answer"
    );
    assert!(
        parse_sntp_response(&answer(0b00_010_100, 2, ntp)).is_none(),
        "version 2"
    );
    assert!(
        parse_sntp_response(&answer(0b11_100_100, 2, ntp)).is_none(),
        "the server is not synchronised"
    );
    assert!(
        parse_sntp_response(&answer(SERVER_V4, 0, ntp)).is_none(),
        "stratum 0 is a kiss-of-death"
    );
    assert!(
        parse_sntp_response(&answer(SERVER_V4, 16, ntp)).is_none(),
        "stratum 16 is unsynchronised"
    );
    assert!(
        parse_sntp_response(&answer(SERVER_V4, 2, 0)).is_none(),
        "a zero timestamp"
    );
}

#[test]
fn req_emb_005_ntp_era_one_after_2036_is_read_as_unix_time() {
    // 2040-01-01 00:00:00 UTC is Unix 2_208_988_800 and NTP 4_417_977_600 = 2^32 + 123_010_304.
    let wrapped: u32 = 123_010_304;
    assert_eq!(
        parse_sntp_response(&answer(SERVER_V4, 2, wrapped)),
        Some(2_208_988_800)
    );
}
