# HiFi-ESP32 and HiFi-Esparagus

The Sonocotta [HiFi-ESP32](https://github.com/sonocotta/esp32-audio-dock) boards pair an
ESP32 or ESP32-S3 with a TI **PCM5100** I2S DAC and a line-level output. There is no
amplifier on board, so these feed an existing amp or a pair of active speakers.

The PCM5100 is a plain I2S DAC: no I2C control port, no mute pin and no hardware volume
register. The firmware therefore does volume in software and the board support code has
nothing to do beyond bringing up the SPI bus that Ethernet and the display share.

## Variants

| Environment | Chip | Ethernet | Display | Bluetooth | Prebuilt |
| --- | --- | :-: | :-: | :-: | :-: |
| `hifi-esp32` | ESP32 | yes | SH1106 OLED | yes | yes |
| `hifi-esp32-plus` | ESP32 | yes | SH1106 OLED | yes | yes |
| `hifi-esparagus` | ESP32 | — | — | yes | yes |
| `hifi-esp32-s3` | ESP32-S3 | yes | SH1106 OLED | — | yes |
| `hifi-esp32-s3-plus` | ESP32-S3 | yes | SH1106 OLED | — | yes |
| `hifi-esparagus-s3` | ESP32-S3 | — | — | — | yes |

The **Esparagus** variants are the same audio design without the Ethernet jack and the
display header; they carry a WS2812 status LED instead. Bluetooth Classic exists only on
the original ESP32, so neither S3 variant has Bluetooth.

The **Plus** boards carry a PCM5122 instead of the PCM5100 — see
[HiFi-ESP32-Plus and HiFi-ESP32-S3-Plus](#hifi-esp32-plus-and-hifi-esp32-s3-plus) below.

Every ESP32 build includes Bluetooth, off until you
[switch it on in the web UI](../features/bluetooth.md#turning-it-on).

## Features

- PCM5100 line-level DAC, all 8 MB flash
- Software volume control — the DAC has no volume register
- [Bluetooth A2DP](../features/bluetooth.md) on the ESP32 variants
- [W5500 SPI Ethernet](../features/ethernet.md) with automatic WiFi failover, on the
  non-Esparagus variants
- [SH1106 OLED](../features/oled-display.md) over SPI, sharing the Ethernet bus, on the
  non-Esparagus variants

## Flashing

=== "Browser"

    Use the HiFi installer for your board on the
    [flashing page](../getting-started/flashing.md).

=== "PlatformIO"

    ```bash
    # ESP32 — AirPlay + Bluetooth + Ethernet + OLED
    pio run -e hifi-esp32 -t upload
    pio run -e hifi-esp32 -t uploadfs

    # ESP32 — Esparagus variant, AirPlay + Bluetooth over WiFi
    pio run -e hifi-esparagus -t upload
    pio run -e hifi-esparagus -t uploadfs

    # ESP32-S3 — AirPlay + Ethernet + OLED
    pio run -e hifi-esp32-s3 -t upload
    pio run -e hifi-esp32-s3 -t uploadfs

    # ESP32-S3 — Esparagus variant
    pio run -e hifi-esparagus-s3 -t upload
    pio run -e hifi-esparagus-s3 -t uploadfs

    # Plus boards — PCM5122 under I2C control
    pio run -e hifi-esp32-plus -t upload
    pio run -e hifi-esp32-s3-plus -t upload
    ```

=== "ESP-IDF"

    ```bash
    idf.py --preset hifi-esp32 build
    idf.py --preset hifi-esp32 -p /dev/ttyUSB0 flash
    ```

    Each environment has a preset of the same name: `hifi-esp32-s3` for the S3 revision,
    `hifi-esparagus` and `hifi-esparagus-s3` for the Esparagus variants, and
    `hifi-esp32-plus` and `hifi-esp32-s3-plus` for the Plus boards.

## Default GPIO assignments

| Function | ESP32 | ESP32-S3 | Notes |
| --- | :-: | :-: | --- |
| I2S BCK | 26 | 14 | Bit clock |
| I2S WS | 25 | 15 | Word select (LRCLK) |
| I2S DO | 22 | 16 | Serial audio data |
| I2S MCLK | — | — | Not used; the PCM5100 recovers its own clock |
| Status LED | 33 | 9 | Addressable RGB, Esparagus variants only |
| SPI SCLK | 18 | 12 | Shared by Ethernet and display |
| SPI MOSI | 23 | 11 | Shared by Ethernet and display |
| SPI MISO | 19 | 13 | Ethernet only |
| Ethernet CS | 5 | 10 | W5500 |
| Ethernet INT | 35 | 6 | W5500 |
| Ethernet RST | 14 | 5 | W5500 |
| Display CS | 15 | 39 | SH1106 OLED |
| Display DC | 4 | 40 | SH1106 OLED |
| Display RST | 32 | 38 | SH1106 OLED |

The Esparagus variants use the same I2S pins and leave the SPI block unconfigured.

## HiFi-ESP32-Plus and HiFi-ESP32-S3-Plus

The **Plus** boards swap the PCM5100 for a **PCM5122**: the same line-level output on the
same I2S pins, but with an I2C control port at address **0x4D**. The firmware programs it
at boot to run its PLL from BCK, since neither board wires MCLK, and then uses the chip's
own digital volume instead of attenuating in software, as it does for any board whose
`dac.type` names a DAC it drives. The
DAC's `XSMT` line is raised only while audio is playing, driven from playback events.
Ethernet and the OLED sit on the shared SPI bus exactly as on the plain boards, and the
PCM5122's DSP is not exposed.

| Function | HiFi-ESP32-Plus | HiFi-ESP32-S3-Plus |
| --- | :-: | :-: |
| I2S BCK | 26 | 14 |
| I2S WS | 25 | 15 |
| I2S DO | 22 | 16 |
| DAC I2C SDA | 21 | 42 |
| DAC I2C SCL | 27 | 41 |
| DAC `XSMT` | 13 | 4 |

Everything else — the SPI bus, Ethernet and the display — matches the plain board of the
same chip in the [table above](#default-gpio-assignments).

!!! warning "Latest board revision only"

    The `hifi-esp32-plus` board preset describes board **rev J1 and later**, and
    `hifi-esp32-s3-plus` describes **rev H1 and later**. The revision before each wires SDA
    and SCL the other way round and answers at 0x4C, so with the preset as it stands an
    earlier board will not find its DAC. Swap `i2c.sda` and `i2c.scl` on the Hardware page
    (see [custom board configuration](custom.md)); the driver falls back to scanning the
    PCM512x's strap addresses, so it finds 0x4C by itself.

Neither board is fitted with the WS2812 status LED its footprint allows, so neither preset
enables one. Set `led.rgb` to 12 (ESP32) or 9 (S3) on the Hardware page if yours has one.

## Related

- [Loud-ESP32](loud-esp32.md) — the same layout with MAX98357A amplifiers on board
- [Amped-ESP32](amped-esp32.md) — a PCM5100 with a TPA31xx amplifier behind it
- [Bluetooth A2DP](../features/bluetooth.md)
- [Ethernet (W5500)](../features/ethernet.md)
- [Build environments](../reference/build-environments.md)
