//! Telemetry payload, URL redaction for logs, and posting policy.
use alloc::format;
use alloc::string::{String, ToString};

/// REQ-TEL-001: JSON body of the telemetry POST (see the HTTP contract).
///
/// The device identifier is restricted to `[A-Za-z0-9._-]`; anything else is
/// replaced with `_`, so the hand-built JSON can never be broken out of.
#[must_use]
pub fn build_telemetry_payload(device: &str, tick: u32) -> String {
    let device: String = device
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!(r#"{{"device":"{device}","tick":{tick}}}"#)
}

/// REQ-SEC-001: reduce a URL to `scheme://host[:port]` (plus `/...` when a
/// path or query exists) so credentials, tokens and paths never reach a log.
#[must_use]
pub fn redact_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return if url.is_empty() {
            String::new()
        } else {
            "<invalid-url>".to_string()
        };
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let suffix = if authority_end < rest.len() {
        "/..."
    } else {
        ""
    };
    format!("{scheme}://{host}{suffix}")
}

/// REQ-SEC-003: decide whether a telemetry POST may be attempted now.
///
/// TLS certificate validity is only meaningful with a correct clock, so an
/// `https://` URL is not used until time has been synchronised.
#[must_use]
pub fn should_post_telemetry(wifi_connected: bool, time_synced: bool, url: &str) -> bool {
    let url = url.trim();
    if !wifi_connected || url.is_empty() {
        return false;
    }
    let is_tls = url
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"));
    time_synced || !is_tls
}

/// REQ-TEL-002: only HTTP 2xx counts as delivered.
#[must_use]
pub fn is_success_status(status: u16) -> bool {
    (200..300).contains(&status)
}

/// The parts of a telemetry URL the HTTPS client needs (REQ-TEL-003).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UrlParts<'a> {
    pub host: &'a str,
    pub port: u16,
    /// Path and query, starting with `/` (`/` when the URL has none).
    pub path: &'a str,
}

/// Split a **validated** `https://` URL (see `config::validate_telemetry_url`) into host, port and
/// path. The port is 443 when none is given. IPv6 literals in brackets are returned without the
/// brackets. Returns `None` for anything that is not `https://host[:port][/path]`.
#[must_use]
pub fn split_https_url(url: &str) -> Option<UrlParts<'_>> {
    let scheme_end = url.find("://")?;
    if !url.get(..scheme_end)?.eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = url.get(scheme_end + 3..)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest.get(..authority_end)?;
    let tail = rest.get(authority_end..)?;
    let path = if tail.is_empty() || !tail.starts_with('/') {
        "/"
    } else {
        tail
    };
    let (host, port_text) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']')?;
        (host, after.strip_prefix(':'))
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, Some(port))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return None;
    }
    let port = match port_text {
        Some(text) => text.parse::<u16>().ok().filter(|port| *port != 0)?,
        None => 443,
    };
    Some(UrlParts { host, port, path })
}
