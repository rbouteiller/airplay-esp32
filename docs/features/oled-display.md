# OLED display

A small OLED screen can show the currently playing track: title, artist, album, a progress
bar and playback time. Long text scrolls automatically and a pause indicator appears when
playback is paused.

These panels are widely available for $1–2. Search for "0.96 inch OLED I2C SSD1306".

## Supported displays

| Controller | Resolution | Bus |
| --- | --- | --- |
| SSD1306 | 128×64 | I2C or SPI |
| SH1106 | 128×64 | I2C or SPI |
| SSD1309 | 128×64 | I2C or SPI |
| SH1107 | 128×128 | I2C or SPI |

128×32 panels (SSD1306 and SH1106) also work and switch to a compact two-line layout.

## Wiring (I2C, the default)

An example for an original ESP32 — any free GPIOs will do:

| OLED pin | ESP32 GPIO | Function |
| --- | --- | --- |
| SDA | 21 | I2C data |
| SCL | 22 | I2C clock |
| VCC | 3.3 V | Power |
| GND | GND | Ground |

The default I2C address is `0x3C`. If your panel uses `0x3D`, set `display.addr` to it.

## Enabling the display

The display is **off by default**, except on boards that come with one. Every firmware
image has the OLED driver built in (`CONFIG_DISPLAY_OLED`), so turning it on only means
describing the panel: on the device's **Hardware** page, or in a board's JSON
(`config/boards/<id>.json`) to make it a build's default. See
[custom board configuration](../boards/custom.md). For the wiring above:

```json
"display": {
  "driver": "ssd1306",
  "bus": "i2c",
  "sda": 21,
  "scl": 22
}
```

Changes take effect on restart.

## Options

These are the fields of the board's `display` section.

| Field | Default | Description |
| --- | --- | --- |
| `driver` | `none` | `ssd1306`, `sh1106`, `ssd1309` or `sh1107` |
| `height` | 64 | 64, or 32 for a 128×32 panel |
| `bus` | `i2c` | `i2c` or `spi` |
| `sda`, `scl` | — | The panel's own I2C pins. Left empty, it shares the DAC's bus (`i2c.sda`, `i2c.scl`) |
| `addr` | `0x3C` | 7-bit address, 0x3C or 0x3D. The Hardware page takes hex; in JSON it is a plain number (60 or 61) |
| `flip` | `false` | Rotate output 180° |

In SPI mode the panel takes `cs`, `dc` and `rst` from the `display` section, and its clock
and data lines from the board's shared SPI bus (`spi.clk`, `spi.mosi`). How often the
display redraws (500 ms, 100–5000 ms) is still a build option, **Display refresh
interval** in `menuconfig`.

!!! note "Submodules required"

    OLED rendering uses the `u8g2` and `u8g2-hal-esp-idf` git submodules. Clone with
    `--recursive`, or run `git submodule update --init --recursive` in an existing
    checkout, otherwise the build fails.
