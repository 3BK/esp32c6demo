//! The HTTPS telemetry POST: DNS, TCP, TLS with `mbedtls-rs`, a minimal HTTP/1.1 exchange
//! (REQ-SEC-003, REQ-SEC-005, REQ-TEL-001 to REQ-TEL-003).
//!
//! Policy that is the library's: the payload (`telemetry::build_telemetry_payload`), the URL
//! (`telemetry::split_https_url`), what counts as delivery (`telemetry::is_success_status`), and when
//! to post at all (`telemetry::should_post_telemetry`: connected **and the clock set**).
//!
//! **TLS and the clock - NOT DONE (R-44).** `mbedtls-rs` does not check certificate validity dates
//! unless a wall clock is installed (its `hook-wall-clock` feature); without it an expired certificate
//! is accepted even when verification is required. This file gates the session on `Shared::clock`
//! being set (so the device never talks TLS before SNTP has answered), but the hook that gives
//! Mbed TLS the date is **not installed**: its API was not read. Until it is, treat server certificate
//! validity as *not enforced* (HAT-5 case (b) shows whether it is). The `Clock` it needs is
//! `esp32c6_embassy_demo::clock::Clock::unix_seconds`.
//!
//! **TLS and the suites.** Mbed TLS supports AES-256-GCM, SHA-384 and P-384; whether the session
//! configuration can *pin* them (CNSA 1.0, gaps G3 and G5) was not verified, so the collector enforces
//! the policy of `contracts/http-telemetry-contract.json` and HAT-5 shows what was negotiated.
//!
//! **Trust anchor.** The collector's CA is `certs/collector-ca.pem`, compiled in. The file in the
//! package is a placeholder; with it the TLS session is refused (fail closed) until you replace it with
//! your own P-384 CA (which also closes G4).
//!
//! Seen in the `mbedtls-rs` README (read 2026-12-14): `Session::new(tls, socket, &SessionConfig::Client(
//! ..))`, `session.write_all(..).await`, `session.read(buf).await`, `session.close().await`,
//! `mbedtls_rs::io::{Read, Write}`, `TlsReference`, `SessionError`. UNVERIFIED: how a `TlsReference` is
//! made, `ClientSessionConfig` and its fields (modelled on the examples' `certs::client_conf`), the
//! wall-clock hook, and `X509::pem`. `embassy-net` calls (`TcpSocket`, `dns_query`) are the 0.8 API.
use alloc::ffi::CString;
use alloc::string::String;
use alloc::vec::Vec;

use embassy_net::Stack;
use embassy_net::dns::DnsQueryType;
use embassy_net::tcp::TcpSocket;
use embassy_time::Duration;
use esp32c6_embassy_demo::contract::DEVICE_ID;
use esp32c6_embassy_demo::telemetry::{
    build_telemetry_payload, is_success_status, redact_url, split_https_url,
};
use mbedtls_rs::io::{Read, Write};
use mbedtls_rs::{Session, SessionConfig, TlsReference};

/// The collector's CA certificate in PEM (`certs/collector-ca.pem`).
const COLLECTOR_CA_PEM: &[u8] = include_bytes!("../../certs/collector-ca.pem");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpsError {
    /// The URL is not `https://host[:port][/path]`.
    Url,
    /// The clock has not been set: no TLS session (certificate dates cannot be checked).
    ClockNotSet,
    Dns,
    Connect,
    Tls,
    Io,
    /// The collector's answer is not an HTTP status line.
    Response,
    /// The collector answered, and not with 2xx.
    Status(u16),
}

/// UNVERIFIED: modelled on the `client_conf` of the `mbedtls-rs` examples. Certificate validation is
/// required, the server name is checked, TLS 1.2 is the minimum, and the only trust anchor is the
/// collector's CA.
fn client_config<'a>(server_name: &'a core::ffi::CStr) -> mbedtls_rs::ClientSessionConfig<'a> {
    mbedtls_rs::ClientSessionConfig {
        ca_chain: mbedtls_rs::X509::pem(COLLECTOR_CA_PEM).ok(),
        creds: None,
        server_name: Some(server_name),
        auth_mode: mbedtls_rs::AuthMode::Required,
        min_version: mbedtls_rs::TlsVersion::Tls1_2,
        ..Default::default()
    }
}

/// POST one telemetry sample and return `Ok(())` on a 2xx answer.
pub async fn post_tick(
    stack: Stack<'static>,
    tls: TlsReference<'_>,
    clock_is_set: bool,
    url: &str,
    tick: u32,
) -> Result<(), HttpsError> {
    if !clock_is_set {
        return Err(HttpsError::ClockNotSet);
    }
    let parts = split_https_url(url).ok_or(HttpsError::Url)?;
    let addresses = stack
        .dns_query(parts.host, DnsQueryType::A)
        .await
        .map_err(|_| HttpsError::Dns)?;
    let address = addresses.first().copied().ok_or(HttpsError::Dns)?;
    let mut receive = [0u8; 1024];
    let mut transmit = [0u8; 1024];
    let mut socket = TcpSocket::new(stack, &mut receive, &mut transmit);
    socket.set_timeout(Some(Duration::from_secs(10)));
    socket
        .connect((address, parts.port))
        .await
        .map_err(|_| HttpsError::Connect)?;
    let server_name = CString::new(parts.host).map_err(|_| HttpsError::Url)?;
    let mut session = Session::new(
        tls,
        socket,
        &SessionConfig::Client(client_config(&server_name)),
    )
    .map_err(|_| HttpsError::Tls)?;
    let body = build_telemetry_payload(DEVICE_ID, tick);
    let mut request: Vec<u8> = Vec::new();
    request.extend_from_slice(b"POST ");
    request.extend_from_slice(parts.path.as_bytes());
    request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    request.extend_from_slice(parts.host.as_bytes());
    request.extend_from_slice(b"\r\nContent-Type: application/json\r\nContent-Length: ");
    request.extend_from_slice(alloc::format!("{}", body.len()).as_bytes());
    request.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    request.extend_from_slice(body.as_bytes());
    session
        .write_all(&request)
        .await
        .map_err(|_| HttpsError::Io)?;
    // Only the status line is needed; a redirect is a failure (the collector must not redirect).
    let mut head = [0u8; 64];
    let length = session.read(&mut head).await.map_err(|_| HttpsError::Io)?;
    let status = parse_status(&head[..length]).ok_or(HttpsError::Response)?;
    let _ = session.close().await;
    log::info!(
        "HTTPS POST to {} (tick #{tick}) -> status {status}",
        redact_url(url)
    );
    if is_success_status(status) {
        Ok(())
    } else {
        Err(HttpsError::Status(status))
    }
}

/// The status code of an HTTP/1.x status line, or `None`.
#[must_use]
pub fn parse_status(head: &[u8]) -> Option<u16> {
    let text = core::str::from_utf8(head).ok()?;
    let line = text.lines().next()?;
    let mut parts = line.split(' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    parts
        .next()?
        .parse::<u16>()
        .ok()
        .filter(|code| (100..600).contains(code))
}

/// Convenience for the log: the error without any URL or value.
#[must_use]
pub fn describe(error: HttpsError) -> String {
    alloc::format!("{error:?}")
}
