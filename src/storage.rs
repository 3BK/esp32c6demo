//! NVS persistence of the provisioning data. The pure decisions (what a stored value means, what
//! counts as a match) live in the library crate; this file only moves strings and blobs to and
//! from flash.
//!
//! Large values (the certificate chain and the encrypted key) are stored as blobs and read into
//! **heap** buffers: `persist_config` runs inside a BLE write callback on the 6 KiB NimBLE host
//! task stack, which cannot hold several kilobytes of arrays.

use anyhow::{Result, anyhow};
use esp_idf_svc::nvs::{EspNvs, EspNvsPartition, NvsDefault};

use esp32c6_freertos_demo::config::{
    DeviceConfig, Provisioning, ProvisioningState, StoredValues, scrub, stored_values_match,
};
use esp32c6_freertos_demo::contract::{
    KEY_ENT_CHAIN, KEY_ENT_KEY, KEY_ENT_KEY_PASS, KEY_PROV_DONE, KEY_TELEMETRY_URL, KEY_WIFI_IDENTITY,
    KEY_WIFI_MODE, KEY_WIFI_PASS, KEY_WIFI_SSID, NVS_CHAIN_BUF_BYTES, NVS_DONE_BUF_BYTES,
    NVS_IDENTITY_BUF_BYTES, NVS_KEY_BUF_BYTES, NVS_KEY_PASS_BUF_BYTES, NVS_MODE_BUF_BYTES,
    NVS_NAMESPACE, NVS_PASS_BUF_BYTES, NVS_SSID_BUF_BYTES, NVS_URL_BUF_BYTES, PROV_DONE_VALUE,
};

pub type NvsPartition = EspNvsPartition<NvsDefault>;

struct Stored {
    done: bool,
    ssid: Option<String>,
    password: Option<String>,
    mode: Option<String>,
    telemetry_url: Option<String>,
    identity: Option<String>,
    chain_pem: Option<String>,
    key_pem: Option<String>,
    key_passphrase: Option<String>,
}

impl Stored {
    fn values(&self) -> StoredValues<'_> {
        StoredValues {
            done: self.done,
            ssid: self.ssid.as_deref(),
            password: self.password.as_deref(),
            mode: self.mode.as_deref(),
            telemetry_url: self.telemetry_url.as_deref(),
            identity: self.identity.as_deref(),
            chain_pem: self.chain_pem.as_deref(),
            key_pem: self.key_pem.as_deref(),
            key_passphrase: self.key_passphrase.as_deref(),
        }
    }
}

impl Drop for Stored {
    fn drop(&mut self) {
        for secret in [
            self.password.as_mut(),
            self.key_passphrase.as_mut(),
            self.key_pem.as_mut(),
        ]
        .into_iter()
        .flatten()
        {
            scrub(secret);
        }
    }
}

fn read_string(nvs: &EspNvs<NvsDefault>, key: &str, size: usize) -> Option<String> {
    let mut buf = vec![0u8; size];
    match nvs.get_str(key, &mut buf) {
        Ok(value) => value.map(str::to_owned),
        Err(err) => {
            log::warn!("NVS read of '{key}' failed ({err:?}); treating it as unset");
            None
        }
    }
}

fn read_blob_text(nvs: &EspNvs<NvsDefault>, key: &str, size: usize) -> Option<String> {
    let mut buf = vec![0u8; size];
    match nvs.get_raw(key, &mut buf) {
        Ok(Some(bytes)) => match String::from_utf8(bytes.to_vec()) {
            Ok(text) => Some(text),
            Err(_) => {
                log::warn!("NVS blob '{key}' is not valid UTF-8; treating it as unset");
                None
            }
        },
        Ok(None) => None,
        Err(err) => {
            log::warn!("NVS read of '{key}' failed ({err:?}); treating it as unset");
            None
        }
    }
}

fn read_all(nvs: &EspNvs<NvsDefault>) -> Stored {
    Stored {
        done: read_string(nvs, KEY_PROV_DONE, NVS_DONE_BUF_BYTES).as_deref()
            == Some(PROV_DONE_VALUE),
        ssid: read_string(nvs, KEY_WIFI_SSID, NVS_SSID_BUF_BYTES),
        password: read_string(nvs, KEY_WIFI_PASS, NVS_PASS_BUF_BYTES),
        mode: read_string(nvs, KEY_WIFI_MODE, NVS_MODE_BUF_BYTES),
        telemetry_url: read_string(nvs, KEY_TELEMETRY_URL, NVS_URL_BUF_BYTES),
        identity: read_string(nvs, KEY_WIFI_IDENTITY, NVS_IDENTITY_BUF_BYTES),
        chain_pem: read_blob_text(nvs, KEY_ENT_CHAIN, NVS_CHAIN_BUF_BYTES),
        key_pem: read_blob_text(nvs, KEY_ENT_KEY, NVS_KEY_BUF_BYTES),
        key_passphrase: read_string(nvs, KEY_ENT_KEY_PASS, NVS_KEY_PASS_BUF_BYTES),
    }
}

/// REQ-PROV-006: the commit marker decides the state; invalid stored data never stops the boot.
pub fn load_provisioning(partition: NvsPartition) -> Result<Provisioning> {
    let nvs = EspNvs::new(partition, NVS_NAMESPACE, true)?;
    let stored = read_all(&nvs);
    let provisioning = Provisioning::from_stored_values(&stored.values());
    match provisioning.state() {
        ProvisioningState::Unprovisioned => {
            log::info!("No committed configuration: waiting for first-use provisioning over BLE");
        }
        // `Debug` redacts the passphrases and the key, and reduces the URL to scheme and host.
        ProvisioningState::Locked => {
            log::info!("Locked configuration loaded: {:?}", provisioning.config());
        }
        ProvisioningState::Faulted => {
            log::error!(
                "Stored configuration is invalid: no writes accepted; factory reset required"
            );
        }
    }
    Ok(provisioning)
}

/// REQ-PROV-008, REQ-PROV-012: write the configuration with the commit marker last, then read it
/// back and compare. If the read-back differs the marker is removed again, so a failed commit never
/// leaves a marker behind. The read-back goes through the NVS API, so it detects failed or
/// truncated writes but not every possible flash fault.
///
/// Keys that do not belong to the committed mode are removed first, so that a leftover from an
/// interrupted earlier attempt cannot make the read-back (or a later boot) see a mixed
/// configuration.
pub fn persist_config(partition: &NvsPartition, config: &DeviceConfig) -> Result<()> {
    let nvs = EspNvs::new(partition.clone(), NVS_NAMESPACE, true)?;
    nvs.set_str(KEY_WIFI_SSID, &config.ssid)?;
    nvs.set_str(KEY_WIFI_MODE, config.mode.as_str())?;
    nvs.set_str(KEY_TELEMETRY_URL, &config.telemetry_url)?;
    match &config.enterprise {
        Some(enterprise) => {
            nvs.remove(KEY_WIFI_PASS)?;
            nvs.set_str(KEY_WIFI_IDENTITY, &enterprise.identity)?;
            nvs.set_raw(KEY_ENT_CHAIN, enterprise.chain_pem.as_bytes())?;
            nvs.set_raw(KEY_ENT_KEY, enterprise.key_pem.as_bytes())?;
            nvs.set_str(KEY_ENT_KEY_PASS, &enterprise.key_passphrase)?;
        }
        None => {
            nvs.set_str(KEY_WIFI_PASS, &config.password)?;
            for key in [
                KEY_WIFI_IDENTITY,
                KEY_ENT_CHAIN,
                KEY_ENT_KEY,
                KEY_ENT_KEY_PASS,
            ] {
                nvs.remove(key)?;
            }
        }
    }
    nvs.set_str(KEY_PROV_DONE, PROV_DONE_VALUE)?;

    let stored = read_all(&nvs);
    if stored.done && stored_values_match(config, &stored.values()) {
        log::info!("Persisted configuration: {config:?}");
        Ok(())
    } else {
        let _ = nvs.remove(KEY_PROV_DONE);
        Err(anyhow!(
            "read-back after write did not match; commit marker removed"
        ))
    }
}
