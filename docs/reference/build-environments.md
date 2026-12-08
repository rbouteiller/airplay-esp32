# Build environments

There is one firmware **image** per chip. Every image has every DAC driver, display and
Ethernet driver its chip can run, and which board it is on — the DAC, the pins, the
display — is a [board config](../boards/custom.md) read at boot. A **board** build is an
image with that board's preset as its default; nothing else in it differs.

Every build environment below is both a PlatformIO environment and an ESP-IDF configure
preset of the same name. Both are generated from `config/targets.json` by
`scripts/targets.py`. The default is `esp32s3`.

## Images

| Image | Chip | Flash | Notes |
| --- | --- | --- | --- |
| `esp32` | ESP32 | 8 MB | [Bluetooth A2DP](../features/bluetooth.md), off until switched on in the web UI |
| `esp32s2` | ESP32-S2 | 4 MB | USB console |
| `esp32s3` | ESP32-S3 | 8 MB | Default. Adds the ST7789 TFT and the software EQ |
| `esp32s3-uac` | ESP32-S3 | 8 MB | Enumerates as a [USB speaker](../features/usb-audio.md) |
| `esp32s3-usb` | ESP32-S3 | 8 MB | Sends AirPlay audio out over USB instead of I2S; CI only |
| `esp32s3-jtag` | ESP32-S3 | 8 MB | PlatformIO only: `esp32s3`, uploaded over the built-in USB JTAG |
| `esp32c5` | ESP32-C5 | 8 MB | 5 GHz Wi-Fi |
| `esp32s31` | ESP32-S31 | 8 MB | Experimental, not built in CI |
| `esp32p4` | ESP32-P4 | 16 MB | Wi-Fi through an ESP32-C6; experimental, not built in CI |

An image on its own starts as its chip's generic board (a PCM5102A-style I2S DAC on the
documented pins) until a board is chosen on the Hardware page.

The 4 MB original-ESP32 boards (SmartAmp, the Freenove WROVER devkit) have no image: with
Bluetooth, the firmware no longer fits their app slot.

## Boards

| Build | Image | Board | Published |
| --- | --- | --- | :-: |
| `waveshare-esp32s3` | `esp32s3` | Waveshare ESP32-S3-Touch-LCD-1.54 | yes |
| `esp32c5-xiao` | `esp32c5` | Seeed XIAO ESP32-C5 | yes |
| `squeezeamp` | `esp32` | SqueezeAMP | yes |
| `esparagus-audio-brick` | `esp32` | Esparagus Audio Brick | yes |
| `esparagus-audio-brick-s3` | `esp32s3` | Esparagus Audio Brick S3 | yes |
| `esparagus-audio-brick-dual-dac` | `esp32s3` | Esparagus Audio Brick Dual | yes |
| `esparagus-audio-brick-dual-uac` | `esp32s3-uac` | Esparagus Audio Brick Dual, USB speaker as well | yes |
| `esparagus-louder` | `esp32` | Louder Esparagus | yes |
| `esparagus-louder-s3` | `esp32s3` | Louder Esparagus S3 | yes |
| `esparagus-echo` | `esp32s3` | Esparagus-Echo | yes |
| `hifi-esp32` | `esp32` | HiFi-ESP32 | yes |
| `hifi-esp32-plus` | `esp32` | HiFi-ESP32-Plus | yes |
| `hifi-esparagus` | `esp32` | HiFi-Esparagus | yes |
| `hifi-esp32-s3` | `esp32s3` | HiFi-ESP32-S3 | yes |
| `hifi-esp32-s3-plus` | `esp32s3` | HiFi-ESP32-S3-Plus | yes |
| `hifi-esparagus-s3` | `esp32s3` | HiFi-Esparagus-S3 | yes |
| `loud-esp32` | `esp32` | Loud-ESP32 | yes |
| `loud-esparagus` | `esp32` | Loud-Esparagus | yes |
| `loud-esp32-s3` | `esp32s3` | Loud-ESP32-S3 | yes |
| `amped-esp32` | `esp32` | Amped-ESP32 | yes |
| `amped-esparagus` | `esp32` | Amped-Esparagus | yes |
| `amped-esp32-s3` | `esp32s3` | Amped-ESP32-S3 | yes |
| `amped-esp32-plus` | `esp32` | Amped-ESP32-Plus | yes |
| `amped-esp32-s3-plus` | `esp32s3` | Amped-ESP32-S3-Plus | yes |
| `louder-esp32` | `esp32` | Louder-ESP32 | yes |
| `louder-esp32-plus` | `esp32` | Louder-ESP32-Plus | yes |
| `louder-esp32-s3` | `esp32s3` | Louder-ESP32-S3 | yes |
| `louder-esp32-s3-plus` | `esp32s3` | Louder-ESP32-S3-Plus | yes |
| `louder-esp32-s3-pro` | `esp32s3` | Louder-ESP32-S3-Pro | yes |
| `louder-esp32-s3-mini` | `esp32s3` | Louder-ESP32-S3-Mini | yes |
| `amped-esparagus-plus-s3` | `esp32s3` | Amped-Esparagus-Plus-S3 | — |
| `louder-esp32-s3-mini-uac` | `esp32s3-uac` | Louder-ESP32-S3-Mini, USB speaker as well | — |

"Published" builds get a prebuilt binary on every release and in the
[browser installer](../getting-started/flashing.md), alongside the `esp32`, `esp32s2` and
`esp32s3` images. Each needs a matching `docs/firmware/<name>.json` manifest. The same
list runs on every push to `staging` and publishes a rolling
[beta](../getting-started/flashing.md#beta-builds) pre-release. Any board can be built
locally, published or not, and any preset can be chosen on the Hardware page of the
matching image.

Every Esparagus board is fitted with a TAS58xx amplifier, either a TAS5825M or a TAS5805M.
The driver reads the die ID at startup and configures whichever it finds, so the preset
does not have to know which part is on the board.

The dual-DAC builds drive an [Audio Brick Dual](../boards/esparagus-audio-brick-dual-dac.md)
with two amplifiers: stereo at I2C address 0x4C and a second at 0x4D, wired either as a
bridged (PBTL) mono output or as a second stereo pair. `-dual-uac` adds USB audio to the
same board.

### Sonocotta audio dock boards

The [HiFi](../boards/hifi-esp32.md), [Loud](../boards/loud-esp32.md),
[Amped](../boards/amped-esp32.md) and [Louder](../boards/louder-esp32.md) families all
come in an `-esp32` form with an Ethernet jack and an OLED header, and an `-esparagus`
form without either. Bluetooth Classic exists only on the original ESP32, so no S3
board has Bluetooth.


A **Plus** board swaps the family's plain part for one with an I2C control port: a
**PCM5122** in place of the PCM5100 on HiFi and Amped, a **TAS5825M** in place of the
TAS5805M on Louder. Volume then happens in the DAC rather than in software. The pinout
is otherwise the plain board's, so the Plus presets add the I2C bus and the DAC's address
— pick the one that matches the silicon. `louder-esp32-s3-pro` is a
Louder-ESP32-S3-Plus with an [ST7789 TFT](../features/tft-display.md) in place of the
OLED and an RGB LED.

The Plus presets describe the **latest** board revision only — rev J1 and later on
the ESP32 boards, rev H1 and later on the S3 ones. Earlier revisions wire SDA and SCL
the other way round and answer at a different I2C address.

## How sdkconfig layering works

Kconfig now only decides what an image can do, not which board it is on. All of it lives
in **`config/`**; the generated `sdkconfig` is a build artifact.

An image names its sdkconfig files left to right, later ones overriding earlier ones:

```text
config/sdkconfig.defaults          every image
config/sdkconfig.defaults.<chip>   loaded by ESP-IDF straight after, without being named
config/sdkconfig.defaults.uac      the esp32s3-uac image only
```

`config/sdkconfig.defaults.esp32` compiles [Bluetooth A2DP](../features/bluetooth.md) into
the ESP32 image; it stays off until switched on in the web UI. The board itself is
`AIRPLAY_BOARD`, a preset id or a path to a board file, which a board build passes as
`-DAIRPLAY_BOARD=<id>`.

!!! warning "Delete the cached sdkconfig after changing defaults"

    A generated sdkconfig is cached (`sdkconfig.<env>` in the project root for PlatformIO,
    `build/<preset>/sdkconfig` for ESP-IDF). If you change any defaults, delete it before
    rebuilding or the old values are silently reused. A board config change needs no
    rebuild at all.

## Common commands

```bash
pio run -e <env> -t build      # Build
pio run -e <env> -t upload     # Build and flash over USB
pio run -e <env> -t uploadfs   # Flash the SPIFFS image from data/
pio run -e <env> -t monitor    # Serial monitor at 115200 baud
pio run -e <env> -t menuconfig # Kconfig configuration

idf.py --preset <env> build                    # The same with ESP-IDF
idf.py --preset esp32s3 -DAIRPLAY_BOARD=<id> build
```

To run as a board of your own, see [custom board configuration](../boards/custom.md).
