//! SNTP and the telemetry loop (REQ-SEC-003, REQ-TEL-001 to REQ-TEL-003, REQ-EMB-005).
//!
//! SNTP is a few lines of UDP, and its packet logic (`clock::build_sntp_request`,
//! `clock::parse_sntp_response`) is the library's and is host-tested, so no SNTP crate is needed. The
//! answer sets `Shared::clock`; until it has, nothing is posted over TLS.
//!
//! Names are the `embassy-net` 0.8 API: `UdpSocket::new(stack, rx_meta, rx, tx_meta, tx)`, `bind`,
//! `send_to`, `recv_from`, `Stack::dns_query`. UNVERIFIED: that those signatures are exactly right for
//! the release in use, and `mbedtls_rs::Tls::new` / `reference()` (in `boot.rs`) and that `TlsReference` is `Copy`.

use embassy_net::dns::DnsQueryType;
use embassy_net::udp::{PacketMetadata, UdpSocket};
use embassy_net::{IpEndpoint, Stack};
use embassy_time::{Duration, Timer, with_timeout};
use esp32c6_embassy_demo::clock::{SNTP_PACKET_BYTES, build_sntp_request, parse_sntp_response};
use esp32c6_embassy_demo::config::ProvisioningState;
use esp32c6_embassy_demo::contract::NTP_SERVER;
use esp32c6_embassy_demo::telemetry::should_post_telemetry;
use esp32c6_embassy_demo::watchdog::Task;

use mbedtls_rs::TlsReference;

use super::https::{describe, post_tick};
use super::shared::Shared;

/// Ask the time server once. Returns the Unix time in seconds.
async fn sntp_once(stack: Stack<'static>) -> Option<u64> {
    let addresses = stack.dns_query(NTP_SERVER, DnsQueryType::A).await.ok()?;
    let server = *addresses.first()?;
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx = [0u8; 128];
    let mut tx = [0u8; 128];
    let mut socket = UdpSocket::new(stack, &mut rx_meta, &mut rx, &mut tx_meta, &mut tx);
    socket.bind(0).ok()?;
    socket
        .send_to(&build_sntp_request(), IpEndpoint::new(server, 123))
        .await
        .ok()?;
    let mut answer = [0u8; SNTP_PACKET_BYTES];
    let (length, _from) = with_timeout(Duration::from_secs(5), socket.recv_from(&mut answer))
        .await
        .ok()?
        .ok()?;
    parse_sntp_response(&answer[..length])
}

#[embassy_executor::task]
pub async fn telemetry_task(
    shared: &'static Shared,
    stack: Stack<'static>,
    tls: TlsReference<'static>,
) {
    let mut tick: u32 = 0;
    loop {
        shared.beat(Task::Telemetry);
        Timer::after(Duration::from_secs(2)).await;
        tick = tick.wrapping_add(1);
        let link = shared.link.lock(|link| link.get());
        if !link.connected {
            continue;
        }
        let uptime = Shared::uptime_ms();
        if shared.clock.lock(|clock| clock.get().needs_sync(uptime)) {
            if let Some(unix) = sntp_once(stack).await {
                shared.clock.lock(|clock| {
                    let mut value = clock.get();
                    value.set(unix, Shared::uptime_ms());
                    clock.set(value);
                });
                log::info!("SNTP: the clock is set");
            }
        }
        shared.beat(Task::Telemetry);
        let (url, locked) = {
            let prov = shared.prov.lock().await;
            (
                prov.config().map(|config| config.telemetry_url.clone()),
                prov.state() == ProvisioningState::Locked,
            )
        };
        let clock_set = shared.clock.lock(|clock| clock.get().is_synced());
        let Some(url) = url else { continue };
        if !locked || !should_post_telemetry(link.connected, clock_set, &url) {
            continue;
        }
        match with_timeout(
            Duration::from_secs(30),
            post_tick(stack, tls, clock_set, &url, tick),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => log::warn!(
                "HTTPS telemetry failed for tick #{tick}: {}",
                describe(error)
            ),
            Err(_) => log::warn!("HTTPS telemetry timed out for tick #{tick}"),
        }
    }
}

/// Stands in for [`telemetry_task`] when no TLS context could be made: nothing is sent, but the task
/// keeps reporting to the supervisor (REQ-EMB-004).
#[embassy_executor::task]
pub async fn telemetry_idle_task(shared: &'static Shared) {
    loop {
        shared.beat(Task::Telemetry);
        Timer::after(Duration::from_secs(1)).await;
    }
}
