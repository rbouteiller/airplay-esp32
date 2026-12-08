# ST7789 TFT display

A 1.9" 320×170 colour IPS display can show track metadata over a full-colour bitmap
background, with a progress bar and elapsed/remaining time. Rendering uses
[LVGL 9](https://lvgl.io/) with `esp_lvgl_port`.

<figure markdown>
  ![ST7789 display showing track title, artist and a progress bar](../assets/display_st7789.png){ width="500" }
</figure>

!!! warning "ESP32-S3 with PSRAM required"

    This driver is not viable on the original ESP32. LVGL 9 plus the AirPlay audio
    pipeline plus WiFi exceeds the internal SRAM budget, and a Wrover's 4 MB flash is too
    small once the audio stack, SPIFFS partition and LVGL assets are accounted for.

    `idf_component.yml` enforces this: LVGL and `esp_lvgl_port` are only declared as
    dependencies when the target is `esp32s3`. Non-S3 builds are unaffected — the managed
    components are never downloaded and the OLED driver keeps working.

    Hardware validated on an ESP32-S3 N16R8 (16 MB flash, 8 MB PSRAM); current builds require ESP-IDF 6.1 or newer.

## Wiring

| Display pin | ESP32-S3 GPIO | Function |
| --- | --- | --- |
| SCL / CLK | 18 | SPI clock |
| SDA / MOSI | 17 | SPI data |
| CS | 15 | Chip select |
| DC / RS | 16 | Data / command select |
| RES / RST | 21 | Reset |
| BLK / BL | 38 | Backlight |
| VCC | 3.3 V | Power |
| GND | GND | Ground |

Three boards come with an ST7789 on their display header and configure it themselves, so
none of this wiring applies to them — the pins are in their own pages:

| Board | Panel | Backlight |
| --- | --- | --- |
| [Esparagus Audio Brick Dual](../boards/esparagus-audio-brick-dual-dac.md) | 320×240 | GPIO 2 |
| [Louder-ESP32-S3-Pro](../boards/louder-esp32.md#louder-esp32-s3-pro) | 320×240 | GPIO 42 |
| [Amped-Esparagus-Plus-S3](../boards/amped-esp32.md#amped-esparagus-plus-s3) | 320×240 | GPIO 1 |

## Enabling

The display is **off by default**, except on the boards above. The ESP32-S3 firmware has
the ST7789 driver built in (`CONFIG_DISPLAY_TFT`), so turning it on only means telling it
where the panel is: on the device's **Hardware** page, or in a board's JSON
(`config/boards/<id>.json`) to make it a build's default. See
[custom board configuration](../boards/custom.md). For the wiring above:

```json
"spi": { "clk": 18, "mosi": 17 },
"display": {
  "driver": "st7789",
  "bus": "spi",
  "width": 320,
  "height": 170,
  "gap_y": 35,
  "cs": 15,
  "dc": 16,
  "rst": 21,
  "bl": 38
}
```

The clock and data lines are the board's shared SPI bus (`spi`), which W5500 Ethernet uses
too. `gap_x` and `gap_y` offset the 320×170 window inside the controller's 320×240 RAM;
the 1.9" panel needs `gap_y` 35, while a full 320×240 panel takes 0 for both. Changes
take effect on restart.

## Background image

At startup the driver loads a full-screen background from `/spiffs/bg/background.bin` into
PSRAM and draws all widgets on top of it. With no file present the screen falls back to
solid black and everything still renders correctly.

No background ships with the firmware — one costs 106 KB of SPIFFS, which does not fit
alongside the web UI on a 4 MB board, and most supported boards have no display at all.
To add one:

1. Design your image and export a PNG. Any size works — it gets resized.
2. Convert it from the project root:
   ```bash
   python3 components/display/make_background.py <source.png> [brightness]
   ```
   Brightness ranges from `0.4` to `0.6`. Start at `0.5`; the ST7789 backlight is
   considerably brighter than a monitor.
3. The script writes `data/bg/background.bin`. Get it onto the device either by
   reflashing SPIFFS over serial with `idf.py flash`, or over WiFi:
   ```bash
   curl -X POST "http://<device-ip>/api/fs/upload?path=/spiffs/bg/background.bin" \
        --data-binary @data/bg/background.bin
   ```
   Then reboot — the new background loads on next boot.

There is no web UI for background uploads; the device's web interface covers WiFi setup
and configuration only.

### Colour banding

The panel is RGB565, so red and blue carry 32 levels and green 64, down from 256 each.
Subtle dark gradients show **visible banding**, which is a hardware limit with no complete
software fix. Bold contrast and distinct colour regions render well. The conversion script
applies Floyd–Steinberg dithering, which helps a little.

If colours come out washed out, swapped or psychedelic, the byte order is wrong rather than
the driver — see the colour bar test in the
[display component README](https://github.com/rbouteiller/airplay-esp32/blob/main/components/display/README.md).

## Cover art

Album artwork is disabled by default because it can stall the audio pipeline. If you have
a TFT display and want it, see [AirPlay tuning](airplay-tuning.md#cover-art).

## Implementation notes

Non-obvious integration requirements for ESP-IDF + LVGL 9 + `esp_lvgl_port` — rotation
ordering, LVGL task core affinity, and DMA buffer placement — are documented alongside the
code in the
[display component README](https://github.com/rbouteiller/airplay-esp32/blob/main/components/display/README.md).
