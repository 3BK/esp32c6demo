//! NVS persistence of the provisioning data. The pure decisions (what a stored value means, what
//! counts as a match) live in the library crate; this file only moves strings to and from flash.

use anyhow::{Result, anyhow};
use esp_idf_svc::nvs::{EspNvs, EspNvsPartition, NvsDefault};

use esp32c6_freertos_demo::config::{
    DeviceConfig, Provisioning, ProvisioningState, stored_matches,
};
use esp32c6_freertos_demo::contract::{
    KEY_PROV_DONE, KEY_TELEMETRY_URL, KEY_WIFI_MODE, KEY_WIFI_PASS, KEY_WIFI_SSID,
    NVS_DONE_BUF_BYTES, NVS_MODE_BUF_BYTES, NVS_NAMESPACE, NVS_PASS_BUF_BYTES, NVS_SSID_BUF_BYTES,
    NVS_URL_BUF_BYTES, PROV_DONE_VALUE,
};

pub type NvsPartition = EspNvsPartition<NvsDefault>;

struct Stored {
    done: bool,
    ssid: Option<String>,
    password: Option<String>,
    mode: Option<String>,
    telemetry_url: Option<String>,
}

fn read_string(nvs: &EspNvs<NvsDefault>, key: &str, buf: &mut [u8]) -> Option<String> {
    match nvs.get_str(key, buf) {
        Ok(value) => value.map(str::to_owned),
        Err(err) => {
            log::warn!("NVS read of '{key}' failed ({err:?}); treating it as unset");
            None
        }
    }
}

fn read_all(nvs: &EspNvs<NvsDefault>) -> Stored {
    let mut done_buf = [0u8; NVS_DONE_BUF_BYTES];
    let mut ssid_buf = [0u8; NVS_SSID_BUF_BYTES];
    let mut pass_buf = [0u8; NVS_PASS_BUF_BYTES];
    let mut mode_buf = [0u8; NVS_MODE_BUF_BYTES];
    let mut url_buf = [0u8; NVS_URL_BUF_BYTES];
    Stored {
        done: read_string(nvs, KEY_PROV_DONE, &mut done_buf).as_deref() == Some(PROV_DONE_VALUE),
        ssid: read_string(nvs, KEY_WIFI_SSID, &mut ssid_buf),
        password: read_string(nvs, KEY_WIFI_PASS, &mut pass_buf),
        mode: read_string(nvs, KEY_WIFI_MODE, &mut mode_buf),
        telemetry_url: read_string(nvs, KEY_TELEMETRY_URL, &mut url_buf),
    }
}

/// REQ-PROV-006: the commit marker decides the state; invalid stored data never stops the boot.
pub fn load_provisioning(partition: NvsPartition) -> Result<Provisioning> {
    let nvs = EspNvs::new(partition, NVS_NAMESPACE, true)?;
    let stored = read_all(&nvs);
    let provisioning = Provisioning::from_stored(
        stored.done,
        stored.ssid.as_deref(),
        stored.password.as_deref(),
        stored.mode.as_deref(),
        stored.telemetry_url.as_deref(),
    );
    match provisioning.state() {
        ProvisioningState::Unprovisioned => {
            log::info!("No committed configuration: waiting for first-use provisioning over BLE");
        }
        // `Debug` redacts the passphrase and reduces the URL to scheme and host.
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
pub fn persist_config(partition: &NvsPartition, config: &DeviceConfig) -> Result<()> {
    let nvs = EspNvs::new(partition.clone(), NVS_NAMESPACE, true)?;
    nvs.set_str(KEY_WIFI_SSID, &config.ssid)?;
    nvs.set_str(KEY_WIFI_PASS, &config.password)?;
    nvs.set_str(KEY_WIFI_MODE, config.mode.as_str())?;
    nvs.set_str(KEY_TELEMETRY_URL, &config.telemetry_url)?;
    nvs.set_str(KEY_PROV_DONE, PROV_DONE_VALUE)?;

    let stored = read_all(&nvs);
    let matches = stored.done
        && stored_matches(
            config,
            stored.ssid.as_deref(),
            stored.password.as_deref(),
            stored.mode.as_deref(),
            stored.telemetry_url.as_deref(),
        );
    if matches {
        log::info!("Persisted configuration: {config:?}");
        Ok(())
    } else {
        let _ = nvs.remove(KEY_PROV_DONE);
        Err(anyhow!(
            "read-back after write did not match; commit marker removed"
        ))
    }
}
