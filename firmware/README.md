# Prebuilt firmware

Builds of this tree, kept here so a device can be flashed without a toolchain.

| File | Version | Target | Size | SHA-256 |
|---|---|---|---|---|
| `airplay2-receiver-0.3.0-Octopus-esp32c5.bin` | `0.3.0-Octopus` | ESP32-C5 (ESP32-C5-WROOM-1-N16R8, 16 MB flash / 8 MB PSRAM) | 1,764,992 B | `8FAB9440C1D81EC8559494E0DDA5A9A7CFD8CBBFE8FCC4185D96C66E0BE4D59D` |

Built with ESP-IDF v6.1, defaults `config/sdkconfig.defaults` + `config/sdkconfig.defaults.c5wroom16`.

## Flashing

Over the air, from the running device (the WebUI does the same thing):

```sh
curl -X POST --data-binary @airplay2-receiver-0.3.0-Octopus-esp32c5.bin \
     http://<device-ip>/api/ota/update
```

Over USB (replaces the app partition only, keeps NVS settings):

```sh
esptool --chip esp32c5 -b 460800 --before default-reset --after hard-reset \
    write-flash 0x20000 airplay2-receiver-0.3.0-Octopus-esp32c5.bin
```

Full chip erase + partitions: use `build/bootloader/bootloader.bin` at `0x2000`,
`build/partition_table/partition-table.bin` at `0x8000`,
`build/ota_data_initial.bin` at `0x19000`, `build/storage.bin` at `0x620000`.

## What this build does that upstream 35be6fc does not

See [`docs/octopus-fork.md`](../docs/octopus-fork.md). The short version: IPv4
fragment reassembly is on (without it every large ALAC datagram was dropped),
24-bit ALAC decodes at all, and the WebUI grew a resource monitor.
