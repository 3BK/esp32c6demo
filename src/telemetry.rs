//! Telemetry payload, URL redaction for logs, and posting policy.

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
