//! Unit tests: splitting the validated telemetry URL for the HTTPS client (REQ-TEL-003).
use esp32c6_embassy_demo::config::validate_telemetry_url;
use esp32c6_embassy_demo::telemetry::{UrlParts, split_https_url};

fn parts(url: &str) -> Option<UrlParts<'_>> {
    split_https_url(url)
}

#[test]
fn req_tel_003_host_port_and_path_are_split() {
    assert_eq!(
        parts("https://telemetry.example.test/ingest"),
        Some(UrlParts {
            host: "telemetry.example.test",
            port: 443,
            path: "/ingest"
        })
    );
    assert_eq!(
        parts("https://telemetry.example.test:8443/v1/ingest?x=1"),
        Some(UrlParts {
            host: "telemetry.example.test",
            port: 8443,
            path: "/v1/ingest?x=1"
        })
    );
    assert_eq!(
        parts("HTTPS://Telemetry.Example.Test"),
        Some(UrlParts {
            host: "Telemetry.Example.Test",
            port: 443,
            path: "/"
        })
    );
}

#[test]
fn req_tel_003_an_ipv6_literal_loses_its_brackets() {
    assert_eq!(
        parts("https://[2001:db8::1]:8443/ingest"),
        Some(UrlParts {
            host: "2001:db8::1",
            port: 8443,
            path: "/ingest"
        })
    );
    assert_eq!(
        parts("https://[2001:db8::1]/ingest"),
        Some(UrlParts {
            host: "2001:db8::1",
            port: 443,
            path: "/ingest"
        })
    );
}

#[test]
fn req_tel_003_anything_that_is_not_https_is_refused() {
    for url in [
        "http://telemetry.example.test/",
        "ftp://telemetry.example.test/",
        "telemetry.example.test/ingest",
        "https://",
        "https:///ingest",
        "https://:8443/",
        "https://telemetry.example.test:0/",
        "https://telemetry.example.test:65536/",
        "https://telemetry.example.test:notaport/",
        "https://[::1/",
    ] {
        assert_eq!(parts(url), None, "{url}");
    }
}

#[test]
fn req_tel_003_every_url_the_device_accepts_can_be_split() {
    for url in [
        "https://telemetry.example.test",
        "https://telemetry.example.test:8443/v1/ingest?x=1",
        "https://[2001:db8::1]:8443/ingest",
        "HTTPS://telemetry.example.test/ingest",
    ] {
        assert_eq!(validate_telemetry_url(url), Ok(()), "{url}");
        assert!(split_https_url(url).is_some(), "{url}");
    }
}
