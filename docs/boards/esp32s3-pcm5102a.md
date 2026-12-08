# ESP32-S3 + PCM5102A

The cheapest and most common build: a generic ESP32-S3 dev board with an external
PCM5102A I2S DAC plugged straight onto its pins. This is the default build environment
(`esp32s3`) and the configuration the project is developed against.

For the parts list and step-by-step assembly, see
[shopping list](../getting-started/shopping-list.md) and
[assembly](../getting-started/assembly.md).

## Default I2S pins

| Function | GPIO | PCM5102A pin |
| --- | --- | --- |
| Bit clock | 11 | BCK |
| Audio data | 12 | DIN |
| Word select (LRCLK) | 13 | LCK |
| Software ground | 14 | GND |
| Power | 5V | VIN |

MCLK is not needed by the PCM5102A, which generates it internally. It is nonetheless
routed to GPIO8 by default, which is useful if you want to drive a different converter
such as a WM8805 I2S-to-S/PDIF bridge.

Pins can be changed on the device's **Hardware** page, or in the board's JSON — the
`i2s` section (`mclk`, `bck`, `ws`, `dout`, `gnd`). See
[custom board configuration](custom.md).

The firmware compensates for the PCM5102A's normal filter (FLT low, as in the
[shopping-list photo](../getting-started/shopping-list.md#check-the-dac-board)), 22 samples.
If you strap FLT high or use a different DAC, change `dac.delay` on the Hardware page to
match: `pcm510x-low-latency` for FLT high, or `custom` with the delay in `dac.delay_q4` (sixteenths of a sample).

!!! warning "Bridge VIN/VOUT"

    Most ESP32-S3 boards ship with the VIN/VOUT solder pads open. Bridge them, or the
    DAC gets no 5 V power and you hear nothing.

## Flashing

=== "Browser"

    Use the installer on the [flashing page](../getting-started/flashing.md).

=== "PlatformIO"

    ```bash
    pio run -e esp32s3 -t upload
    pio run -e esp32s3 -t uploadfs
    ```

    The second command is required — it writes the web UI to SPIFFS.

=== "ESP-IDF"

    ```bash
    idf.py --preset esp32s3 build
    idf.py --preset esp32s3 -p /dev/ttyUSB0 flash
    ```

## No Bluetooth on the S3

The ESP32-S3 has Bluetooth LE only, not Bluetooth Classic, so A2DP audio is not available.
The `esp32s3` build contains no Bluetooth support at all. Use an ESP32-based board such as
the [SqueezeAMP](squeezeamp.md) or [Esparagus Audio Brick](esparagus-audio-brick.md) if you
want to stream over Bluetooth.

## Variants

### Waveshare ESP32-S3

Waveshare's ESP32-S3 boards use a different pin arrangement and have their own environment
and prebuilt binary:

```bash
pio run -e waveshare-esp32s3 -t upload
pio run -e waveshare-esp32s3 -t uploadfs
```

### JTAG debugging

`esp32s3-jtag` extends the `esp32s3` environment and uploads over the built-in USB JTAG
bridge instead of the serial bootloader:

```bash
pio run -e esp32s3-jtag -t upload
```

### ESP32-S2

An ESP32-S2 build is produced in CI and published as
`airplay2-receiver-esp32s2.bin`, flashable from the
[browser installer](../getting-started/flashing.md). There is no PlatformIO environment for
it — build it through ESP-IDF:

```bash
idf.py --preset esp32s2 build
```

### Original ESP32

The `esp32` build is the same firmware for the original ESP32, with Bluetooth A2DP. It
needs a module with 8 MB of flash and PSRAM, such as an ESP32-WROVER-E with 8 MB; 4 MB
modules are no longer supported. Its default I2S pins are BCK 26, WS 25 and DOUT 22 —
change them on the Hardware page to match your wiring. It is also on the
[browser installer](../getting-started/flashing.md).

```bash
pio run -e esp32 -t upload
pio run -e esp32 -t uploadfs
```
