//! A wall clock from SNTP over a monotonic one (REQ-SEC-003, REQ-EMB-005). Pure logic.
//!
//! The Embassy timer gives milliseconds since boot and nothing else. TLS certificate validity needs
//! the date, and `mbedtls-rs` does **not** check validity dates unless a wall clock is installed
//! (its README: without the clock hook an expired certificate is accepted even when verification is
//! required). So the clock is explicit: until SNTP has answered, [`Clock::unix_seconds`] is `None`,
//! the telemetry POST waits (`telemetry::should_post_telemetry`), and the TLS layer fails closed.
use crate::contract::NTP_RESYNC_SECONDS;

/// Seconds between 1900-01-01 (the NTP epoch) and 1970-01-01 (the Unix epoch).
pub const NTP_TO_UNIX_SECONDS: u64 = 2_208_988_800;

/// The clock. `offset_ms` is "Unix time in milliseconds minus uptime in milliseconds" at the moment of
/// the last synchronisation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Clock {
    offset_ms: Option<i128>,
    synced_at_ms: u64,
}

impl Clock {
    /// A clock that has not been set.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            offset_ms: None,
            synced_at_ms: 0,
        }
    }

    /// Set the clock from an SNTP answer: `unix_seconds` was valid at `uptime_ms`. Times before the
    /// year 2020 are refused (a server that answers with the epoch or garbage must not set the clock).
    pub fn set(&mut self, unix_seconds: u64, uptime_ms: u64) -> bool {
        const YEAR_2020: u64 = 1_577_836_800;
        if unix_seconds < YEAR_2020 {
            return false;
        }
        let unix_ms = i128::from(unix_seconds) * 1000;
        self.offset_ms = Some(unix_ms - i128::from(uptime_ms));
        self.synced_at_ms = uptime_ms;
        true
    }

    /// The Unix time in seconds at `uptime_ms`, or `None` until the clock has been set.
    #[must_use]
    pub fn unix_seconds(&self, uptime_ms: u64) -> Option<u64> {
        let offset = self.offset_ms?;
        let now = offset + i128::from(uptime_ms);
        u64::try_from(now / 1000).ok()
    }

    /// True once the clock has been set.
    #[must_use]
    pub const fn is_synced(&self) -> bool {
        self.offset_ms.is_some()
    }

    /// True when the clock is unset or was set more than [`NTP_RESYNC_SECONDS`] ago.
    #[must_use]
    pub const fn needs_sync(&self, uptime_ms: u64) -> bool {
        self.offset_ms.is_none()
            || uptime_ms.saturating_sub(self.synced_at_ms) / 1000 >= NTP_RESYNC_SECONDS
    }
}

/// The Unix time of an NTP timestamp (seconds since 1900), or `None` when it predates 1970.
#[must_use]
pub const fn ntp_to_unix(ntp_seconds: u64) -> Option<u64> {
    ntp_seconds.checked_sub(NTP_TO_UNIX_SECONDS)
}

/// Length of an NTP / SNTP packet without extension fields.
pub const SNTP_PACKET_BYTES: usize = 48;

/// An SNTP client request (RFC 4330): leap indicator 0, version 4, mode 3 (client), everything else
/// zero. The server's answer is the whole of the protocol; the firmware sends this over an
/// `embassy-net` UDP socket (`src/fw/telemetry.rs`).
#[must_use]
pub const fn build_sntp_request() -> [u8; SNTP_PACKET_BYTES] {
    let mut packet = [0u8; SNTP_PACKET_BYTES];
    packet[0] = 0b00_100_011;
    packet
}

/// The Unix time in seconds out of an SNTP answer, or `None` when the answer cannot be trusted:
/// shorter than a packet, not a server answer (mode 4), version below 3, an unsynchronised server
/// (leap indicator 3), a kiss-of-death or unspecified stratum (0), a stratum above 15, or a
/// transmit timestamp of zero or before 1970. This is an unauthenticated time source (G8): the checks
/// keep out garbage, not an attacker who answers well.
#[must_use]
pub fn parse_sntp_response(packet: &[u8]) -> Option<u64> {
    if packet.len() < SNTP_PACKET_BYTES {
        return None;
    }
    let first = *packet.first()?;
    let leap = first >> 6;
    let version = (first >> 3) & 0b111;
    let mode = first & 0b111;
    let stratum = *packet.get(1)?;
    if mode != 4 || version < 3 || leap == 3 || stratum == 0 || stratum > 15 {
        return None;
    }
    let seconds = u32::from_be_bytes([
        *packet.get(40)?,
        *packet.get(41)?,
        *packet.get(42)?,
        *packet.get(43)?,
    ]);
    if seconds == 0 {
        return None;
    }
    // NTP seconds wrap in 2036: values below the 1970 offset are 2036 and later (era 1).
    let unix = if u64::from(seconds) >= NTP_TO_UNIX_SECONDS {
        u64::from(seconds) - NTP_TO_UNIX_SECONDS
    } else {
        u64::from(seconds) + (1u64 << 32) - NTP_TO_UNIX_SECONDS
    };
    Some(unix)
}
