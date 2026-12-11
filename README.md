# ESP32-C6 FreeRTOS Rust Demo

Rust firmware targeting **ESP32-C6-DevKitC-1-N8** (8 MB flash, Wi-Fi 6 / BLE 5) using **ESP-IDF** and **FreeRTOS** via `esp-idf-svc` and `esp32-nimble`.

## Contracts

- `contracts/ble-provisioning-contract.json`: BLE GATT service/characteristic UUIDs, properties, encoding, NVS keys, and status values.
- `contracts/http-telemetry-contract.json`: HTTP POST telemetry headers and JSON payload schema.

## BLE GATT Provisioning (`ESP32C6-PROV`)

- **Service UUID:** `4fafc201-1fb5-459e-8fcc-c5c9c331914b`
- **SSID Characteristic (Write):** `beb5483e-36e1-4688-b7f5-ea07361b26a8`
- **Password Characteristic (Write):** `beb5483e-36e1-4688-b7f5-ea07361b26a9`
- **Telemetry URL Characteristic (Read / Write):** `beb5483e-36e1-4688-b7f5-ea07361b26aa`
- **Wi-Fi Status Characteristic (Read / Notify):** `beb5483e-36e1-4688-b7f5-ea07361b26ab`

## Local Build & Flash

1. Install prerequisites and `espup` (see `esp-rs/espup` docs).
2. Install the ESP32-C6 toolchain and export environment variables:
   ```bash
   espup install --targets esp32c6
   . "$HOME/export-esp.sh"
   ```
3. Build and flash:
   ```bash
   cargo build --target riscv32imac-esp-espidf --release
   cargo espflash flash --target riscv32imac-esp-espidf --monitor
   ```

## GitHub Actions CI

The workflow in `.github/workflows/build.yml` validates the JSON contracts first, builds the release binary, generates both `dist/esp32c6-freertos-demo-app.bin` and `dist/esp32c6-freertos-demo-merged-0x0.bin` (merged bootloader + partition table + app for offset `0x0`), and uploads the `dist/` outputs as a GitHub Actions artifact.
