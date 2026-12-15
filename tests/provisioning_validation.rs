//! Unit tests: validation and normalisation of provisioning input
//! (REQ-PROV-001, REQ-PROV-002, REQ-PROV-003, REQ-PROV-007).

mod common;

use common::{hex_psk, passphrase};
use esp32c6_embassy_demo::config::{
    ConfigError, WifiMode, normalize_password, normalize_ssid, normalize_telemetry_url,
    validate_passphrase, validate_passphrase_for_mode, validate_ssid, validate_telemetry_url,
};
use esp32c6_embassy_demo::contract::{
    MAX_PASSPHRASE_BYTES, MAX_SSID_BYTES, MAX_URL_BYTES, MIN_PASSPHRASE_BYTES,
};

// --- SSID ------------------------------------------------------------------------

#[test]
fn req_prov_001_ssid_accepts_empty_and_up_to_32_bytes() {
    assert_eq!(validate_ssid(""), Ok(()));
    assert_eq!(validate_ssid(&"s".repeat(MAX_SSID_BYTES)), Ok(()));
    // 16 two-byte characters are exactly 32 bytes.
    assert_eq!(validate_ssid(&"\u{e9}".repeat(16)), Ok(()));
}

#[test]
fn req_prov_001_ssid_rejects_overlong_and_control_characters() {
    assert_eq!(
        validate_ssid(&"s".repeat(MAX_SSID_BYTES + 1)),
        Err(ConfigError::SsidTooLong)
    );
    // 17 two-byte characters are 34 bytes: the limit is in bytes, not chars.
    assert_eq!(
        validate_ssid(&"\u{e9}".repeat(17)),
        Err(ConfigError::SsidTooLong)
    );
    assert_eq!(validate_ssid("lab\nap"), Err(ConfigError::ControlCharacter));
    assert_eq!(
        validate_ssid("lab\u{0}ap"),
        Err(ConfigError::ControlCharacter)
    );
}

#[test]
fn req_prov_001_ssid_is_trimmed() {
    assert_eq!(normalize_ssid("  lab-ap \r\n"), "lab-ap");
}

// --- Passphrase ----------------------------------------------------------------------

#[test]
fn req_prov_002_passphrase_accepts_wpa_lengths_and_hex_psk() {
    assert_eq!(
        validate_passphrase(&passphrase(MIN_PASSPHRASE_BYTES)),
        Ok(())
    );
    assert_eq!(
        validate_passphrase(&passphrase(MAX_PASSPHRASE_BYTES)),
        Ok(())
    );
    assert_eq!(validate_passphrase(&hex_psk()), Ok(()));
    assert_eq!(validate_passphrase("with spaces ok"), Ok(()));
}

#[test]
fn req_prov_002_passphrase_rejects_bad_length_and_characters() {
    assert_eq!(
        validate_passphrase(&passphrase(MIN_PASSPHRASE_BYTES - 1)),
        Err(ConfigError::PassphraseLength)
    );
    // 64 characters must be a hexadecimal PSK; 'q' is not a hex digit.
    assert_eq!(
        validate_passphrase(&passphrase(MAX_PASSPHRASE_BYTES + 1)),
        Err(ConfigError::PassphraseCharacters)
    );
    assert_eq!(
        validate_passphrase(&passphrase(MAX_PASSPHRASE_BYTES + 2)),
        Err(ConfigError::PassphraseLength)
    );
    assert_eq!(
        validate_passphrase("abcd\u{7f}efgh"),
        Err(ConfigError::PassphraseCharacters)
    );
    assert_eq!(
        validate_passphrase("abcd\tefg"),
        Err(ConfigError::PassphraseCharacters)
    );
    assert_eq!(
        validate_passphrase("abcd\u{e9}fgh"),
        Err(ConfigError::PassphraseCharacters)
    );
}

#[test]
fn req_prov_002_passphrase_trims_only_line_endings() {
    assert_eq!(normalize_password("two words \r\n"), "two words ");
    assert_eq!(normalize_password(" leading"), " leading");
}

#[test]
fn req_prov_002_empty_passphrase_policy() {
    let result = validate_passphrase("");
    if cfg!(feature = "insecure-lab") {
        assert_eq!(result, Ok(()));
    } else {
        assert_eq!(result, Err(ConfigError::PassphraseLength));
    }
}

// --- Wi-Fi mode ------------------------------------------------------------------------

#[test]
fn req_prov_007_mode_parsing_is_case_insensitive_and_trimmed() {
    assert_eq!(WifiMode::parse("wpa3"), Some(WifiMode::Wpa3));
    assert_eq!(WifiMode::parse(" WPA3\r\n"), Some(WifiMode::Wpa3));
    assert_eq!(WifiMode::parse("Wpa2"), Some(WifiMode::Wpa2));
    for bad in [
        "",
        "wpa",
        "wpa2-wpa3",
        "wpa3-enterprise-128",
        "wpa3-ent",
        "enterprise",
        "wpa-enterprise",
        "open",
        "none",
        "wep",
    ] {
        assert_eq!(WifiMode::parse(bad), None, "{bad}");
    }
}

#[test]
fn req_prov_013_enterprise_modes_are_parsed_and_spelled_in_the_contract_form() {
    assert_eq!(
        WifiMode::parse("wpa2-enterprise"),
        Some(WifiMode::Wpa2Enterprise)
    );
    assert_eq!(
        WifiMode::parse(" WPA3-ENTERPRISE\r\n"),
        Some(WifiMode::Wpa3Enterprise)
    );
    assert_eq!(WifiMode::Wpa2Enterprise.as_str(), "wpa2-enterprise");
    assert_eq!(WifiMode::Wpa3Enterprise.as_str(), "wpa3-enterprise");
    for mode in [
        WifiMode::Wpa3,
        WifiMode::Wpa2,
        WifiMode::Wpa2Enterprise,
        WifiMode::Wpa3Enterprise,
    ] {
        assert_eq!(WifiMode::parse(mode.as_str()), Some(mode));
    }
    assert!(WifiMode::Wpa2Enterprise.is_enterprise());
    assert!(WifiMode::Wpa3Enterprise.is_enterprise());
    assert!(!WifiMode::Wpa3.is_enterprise());
    assert!(!WifiMode::Wpa2.is_enterprise());
}

#[test]
fn req_prov_007_mode_default_and_spelling() {
    assert_eq!(WifiMode::default(), WifiMode::Wpa3);
    assert_eq!(WifiMode::Wpa3.as_str(), "wpa3");
    assert_eq!(WifiMode::Wpa2.as_str(), "wpa2");
}

#[test]
fn req_prov_007_wpa3_rejects_a_raw_hex_key() {
    assert_eq!(
        validate_passphrase_for_mode(WifiMode::Wpa3, &hex_psk()),
        Err(ConfigError::Wpa3Passphrase)
    );
    assert_eq!(
        validate_passphrase_for_mode(WifiMode::Wpa2, &hex_psk()),
        Ok(())
    );
}

#[test]
fn req_prov_007_both_modes_accept_a_normal_password() {
    for mode in [WifiMode::Wpa3, WifiMode::Wpa2] {
        assert_eq!(validate_passphrase_for_mode(mode, &passphrase(20)), Ok(()));
        assert_eq!(
            validate_passphrase_for_mode(mode, &passphrase(7)),
            Err(ConfigError::PassphraseLength)
        );
    }
}

// --- Telemetry URL ---------------------------------------------------------------------

#[test]
fn req_prov_003_url_accepts_https_forms() {
    for url in [
        "https://telemetry.example.test",
        "https://telemetry.example.test:8443/v1/ingest?x=1",
        "HTTPS://telemetry.example.test/ingest",
        "https://[2001:db8::1]:8443/ingest",
        "https://[2001:db8::1]/ingest",
    ] {
        assert_eq!(validate_telemetry_url(url), Ok(()), "{url}");
    }
}

#[test]
fn req_prov_003_empty_url_is_unset() {
    assert_eq!(validate_telemetry_url(""), Ok(()));
    assert_eq!(normalize_telemetry_url("  \r\n"), "");
}

#[test]
fn req_prov_003_url_rejects_other_schemes_and_schemeless_input() {
    for url in [
        "ftp://telemetry.example.test/",
        "ws://telemetry.example.test/",
        "telemetry.example.test/ingest",
        "//telemetry.example.test",
    ] {
        assert_eq!(
            validate_telemetry_url(url),
            Err(ConfigError::UrlScheme),
            "{url}"
        );
    }
}

#[test]
fn req_prov_003_url_rejects_markdown_link_artifact() {
    // Regression: the 0.1.0 default URL and a contract value were pasted from
    // rendered chat text as "[url](url)" and were not valid URLs.
    let pasted = "[https://telemetry.example.test/ingest](https://telemetry.example.test/ingest)";
    assert_eq!(validate_telemetry_url(pasted), Err(ConfigError::UrlScheme));
}

#[test]
fn req_prov_003_http_scheme_policy() {
    let result = validate_telemetry_url("http://lab.example.test/ingest");
    if cfg!(feature = "insecure-lab") {
        assert_eq!(result, Ok(()));
    } else {
        assert_eq!(result, Err(ConfigError::UrlScheme));
    }
}

#[test]
fn req_prov_003_url_rejects_embedded_credentials() {
    for url in [
        "https://user:secret@telemetry.example.test/",
        "https://token@telemetry.example.test/",
        "https://@telemetry.example.test/",
    ] {
        assert_eq!(
            validate_telemetry_url(url),
            Err(ConfigError::UrlCredentials),
            "{url}"
        );
    }
}

#[test]
fn req_prov_003_url_rejects_malformed_authority() {
    for url in [
        "https://",
        "https:///ingest",
        "https://:8443/",
        "https://telemetry.example.test:notaport/",
        "https://telemetry.example.test:0/",
        "https://telemetry.example.test:65536/",
        "https://telemetry.example.test:/",
        "https://[::1/",
        "https://[::1]x/",
        "https://a:b:c/",
    ] {
        assert_eq!(
            validate_telemetry_url(url),
            Err(ConfigError::UrlAuthority),
            "{url}"
        );
    }
}

#[test]
fn req_prov_003_url_rejects_whitespace_and_non_ascii() {
    for url in [
        "https://telemetry.example.test/in gest",
        "https://telemetry.example.test/\u{e9}",
        "https://telemetry.example.test/\n",
    ] {
        assert_eq!(
            validate_telemetry_url(url),
            Err(ConfigError::UrlInvalidCharacter),
            "{url:?}"
        );
    }
}

#[test]
fn req_prov_003_url_length_limit_matches_the_store_limit() {
    let prefix = "https://telemetry.example.test/";
    let at_limit = format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()));
    assert_eq!(at_limit.len(), MAX_URL_BYTES);
    assert_eq!(validate_telemetry_url(&at_limit), Ok(()));

    let over_limit = format!("{at_limit}a");
    assert_eq!(
        validate_telemetry_url(&over_limit),
        Err(ConfigError::UrlTooLong)
    );
}
