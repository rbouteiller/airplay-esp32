# Prebuilt firmware

Builds of this tree, kept here so a device can be flashed without a toolchain.

| File | Version | Target | Size | SHA-256 |
|---|---|---|---|---|
| `airplay2-receiver-0.3.2-Astra-esp32c5.bin` | `0.3.2-Astra` (2026-12-22, app only) | ESP32-C5 (ESP32-C5-WROOM-1-N16R8, 16 MB flash / 8 MB PSRAM) | 1,780,608 B | `DE636EF899B06531C288D5F5CAB661D436482A3E7D27DAFDBD88E497489E8DB0` |
| `airplay2-receiver-0.3.2-Astra-factory16m.bin` | `0.3.2-Astra` (2026-12-22, **whole chip, 0x0**) | ESP32-C5 (ESP32-C5-WROOM-1-N16R8, 16 MB flash / 8 MB PSRAM) | 16,777,216 B | `635D78672D0BA2C7D446B90D04703AFC62DB2D4C2AC4F8C3106A0EABAFEAFBCB` |
| `airplay2-receiver-0.3.1-Astra-esp32c5.bin` | `0.3.1-Astra` (2026-12-22, fixed-point VU, die temperature) | ESP32-C5 (ESP32-C5-WROOM-1-N16R8, 16 MB flash / 8 MB PSRAM) | 1,780,560 B | `A074E041CA5E62E6445BB2CA2AF5582BFAB32D5F2A8E8E7781366B99814E0856` |
| `airplay2-receiver-0.3.0-Astra-esp32c5.bin` | `0.3.0-Astra` (2026-12-22, VU meter) | ESP32-C5 (ESP32-C5-WROOM-1-N16R8, 16 MB flash / 8 MB PSRAM) | 1,775,888 B | `6FC2848323F8ACA026ADC6E9494B1F1803BA04CD109B1A1F96AC0800CF2932B8` |

Built with ESP-IDF v6.1, defaults `config/sdkconfig.defaults` + `config/sdkconfig.defaults.c5wroom16`.

## Flashing

Over the air, from the running device (the WebUI does the same thing):

```sh
curl -X POST --data-binary @airplay2-receiver-0.3.2-Astra-esp32c5.bin \
     http://<device-ip>/api/ota/update
```

Over USB (replaces the app partition only, keeps NVS settings):

```sh
esptool --chip esp32c5 -b 460800 --before default-reset --after hard-reset \
    write-flash 0x20000 airplay2-receiver-0.3.2-Astra-esp32c5.bin
```

On a blank or foreign chip that is not enough: the web pages live in the
`storage` partition, not in the app image, so a chip flashed with the app alone
serves whatever pages it already had (or none). The `-factory16m` image is the
bootloader, partition table, OTA data, app and the SPIFFS image with those pages
merged, padded to the whole 16 MB of flash, and goes at 0x0:

```sh
esptool --chip esp32c5 -b 460800 --before default-reset --after hard-reset \
    write-flash 0x0 airplay2-receiver-0.3.2-Astra-factory16m.bin
```

Its NVS region (0x9000-0x18FFF) is left as erased flash on purpose. That region
is the only place in a working chip that ever holds a WiFi SSID and its
password, which is why a flash dump of a configured speaker cannot be published.
From this image a speaker comes up in its own setup access point and joins a
network when someone types the credentials into the web UI; nothing about your
network is in the file, so the same bytes work for anybody.

Full chip erase + partitions: use `build/bootloader/bootloader.bin` at `0x2000`,
`build/partition_table/partition-table.bin` at `0x8000`,
`build/ota_data_initial.bin` at `0x19000`, `build/storage.bin` at `0x620000`.

## What this build does that upstream 35be6fc does not

See [`docs/octopus-fork.md`](../docs/octopus-fork.md). The short version: IPv4
fragment reassembly is on (without it every large ALAC datagram was dropped),
24-bit ALAC decodes at all, the WebUI grew a resource monitor, and the single
RGB LED became a standard-ballistics VU meter with switchable flat/K/A
weighting.

0.3.1 moves that weighting to fixed point (the C5 has no FPU, so it was costing
9% of the core) and reports the die temperature - `util.temp_c` plus
`util.hist_temp` on `/api/status`, drawn as a fourth trace on the monitor.

0.3.2 is the same firmware with the pages it ships brought up to date: the
monitor is one grid carrying CPU, die temperature and free RAM over the minute,
the detail plots fold out behind a button, PSRAM reads in kilobytes, and the
static files answer `Cache-Control: no-store` so an upload over `/api/fs/upload`
shows on the next reload instead of whenever the browser feels like it.
