# Custom board configuration

Every firmware image runs on any board built around its chip. Which DAC the board has, and
which GPIO each part is wired to, is a **board config**: set on the device's Hardware page,
stored in flash, and read at boot. A custom board needs no build of its own.

## On the Hardware page

Open the device's web UI and choose **Hardware**. The page shows the board the firmware is
running as, and a form with everything the board config holds.

1. Under **Start from preset**, pick the board closest to yours and choose **Load**. This
   only fills in the form.
2. Change what differs. Pins are GPIO numbers; leave a pin empty if the board does not have
   it. Changed fields are highlighted against the running config.
3. Choose **Check** to validate the result. A pin used twice, a pin the chip cannot drive,
   or a DAC that needs an I2C bus without one is reported here.
4. Choose **Save**, then **Restart now** in the banner. The board config only changes at
   boot.

The page offers only what the firmware can drive: DAC drivers and displays it was built
without are left out of the lists.

If a wrong pin leaves the device without audio, the Hardware page is still reachable over
the network. **Use this firmware's default** forgets the saved board and returns to the one
the image was built for. Without a network, erase the flash and install again.

## Board files

The same config, as JSON, is what the presets in `config/boards/` are written in. The
**Board file (JSON)** panel at the bottom of the Hardware page shows the form in that
format: copy or download it to keep a custom board, or paste one in and apply it to the
form.

A board file only needs what differs from the defaults (every pin unset, 16-bit I2S, no
DAC). This one describes an ESP32-S3 with a PCM5102A, two buttons and a status LED:

```json
{
  "id": "my-speaker",
  "name": "My speaker",
  "chip": "esp32s3",
  "i2s": { "bck": 5, "ws": 18, "dout": 19 },
  "dac": { "type": "none", "delay": "pcm510x" },
  "led": { "status": 2 },
  "buttons": { "play_pause": 0, "volume_up": 4 }
}
```

### Fields

| Section | Fields |
| --- | --- |
| top level | `name`, `chip`, `output` (`i2s` or `spdif`) |
| `i2s` | `bck`, `ws`, `dout`, `mclk`, `bits` (16 or 32), `gnd` and `vcc` (pins held low or high to power a DAC module) |
| `spdif` | `dout` |
| `i2c` | `sda`, `scl`, `recover` (clock out a stuck bus at boot) |
| `dac` | `type` (`none`, `tas57xx`, `tas58xx`, `pcm51xx`, `es8311`, `es8388`), `addr`, `enable`, `pdn` (one or two pins), `mute`, `mute_active_high`, `fault`, `jack`, `pbtl`, `gain_unknown_supply`, `max_volume`, `delay`, `delay_q4` |
| `spi` | `clk`, `mosi`, `miso` (shared by Ethernet and an SPI display) |
| `ethernet` | `type` (`none`, `w5500`), `cs`, `int`, `rst` |
| `display` | `driver` (`none`, `ssd1306`, `sh1106`, `ssd1309`, `sh1107`, `st7789`), `bus` (`i2c`, `spi`), `width`, `height`, `gap_x`, `gap_y`, `flip`, `addr`, `sda`, `scl` (an OLED on its own bus), `cs`, `dc`, `rst`, `bl` |
| `led` | `status`, `error`, `rgb` (WS2812), `brightness`, `status_invert`, `error_invert` |
| `buttons` | `play_pause`, `volume_up`, `volume_down`, `next`, `prev`, `rotary_a`, `rotary_b`, `double_click` |
| `usb_pd` | `husb238a`, `max_volts` |

A DAC with an I2C control port (`tas57xx`, `tas58xx`, `pcm51xx`, `es8311`, `es8388`) sets
the volume itself; with `type: none` the firmware scales the samples. `enable` on a plain
DAC is driven high only while playing, as on the MAX98357A and TPA31xx boards. `fault` and
`jack` are active-low inputs. With no `fault` pin a TAS58xx is polled instead. `pbtl` marks
the primary TAS57xx or TAS58xx bridged in copper as one mono output. A TAS57xx has no
PBTL register, so the firmware feeds both of its bridges the left channel (P0-R42), gives
them one volume and one analog gain, and runs it on the mono HybridFlow 4, which sums left
and right in the DSP and leaves the I2S feed stereo for any other amplifier (see
[HybridFlow](../features/hybridflow.md)). `max_volume` (−100 to 0 dB, default −5) is
the level a TAS57xx plays AirPlay's full volume at; the volume curve hangs below it.

With a plain I2S DAC other than a PCM5102A, set `dac.delay` to its filter's group delay
(`cs434x`, `pcm510x-low-latency`, or `custom` with `delay_q4` in 1/16 samples), or
`unknown` and calibrate with the output latency trim on the Configuration page.

## Building with a board as the default

To make a build start as your board rather than the chip's generic preset, name a preset
id or a board file in `AIRPLAY_BOARD`:

=== "ESP-IDF"

    ```bash
    idf.py --preset esp32s3 -DAIRPLAY_BOARD=boards/my-speaker.json build
    ```

=== "PlatformIO"

    Create a `user_platformio.ini` (gitignored, and already pulled in by
    `platformio.ini`):

    ```ini
    [env:my-speaker]
    extends = env:esp32s3
    board_build.cmake_extra_args =
        "-DSDKCONFIG_DEFAULTS=config/sdkconfig.defaults"
        "-DAIRPLAY_BOARD=boards/my-speaker.json"
    ```

    ```bash
    pio run -e my-speaker -t upload
    pio run -e my-speaker -t uploadfs
    ```

A relative path is taken from the project directory. The file is checked at build time
and joins the image's presets. The default only applies to a device with no saved board,
or one whose saved board came from an earlier image default: a board chosen on the
Hardware page survives an update.

To add a board to the project for everyone, put its file in `config/boards/` (the file
name must match its `id`) and see [Adding a board](../contributing.md#adding-a-board).

## Notes

- On an original ESP32, [Bluetooth](../features/bluetooth.md#build-configuration) is
  compiled in and switched on from the web UI.
- What an image can drive at all is still Kconfig: `CONFIG_DAC_TAS57XX` and the other DAC
  drivers, `CONFIG_DISPLAY_OLED`, `CONFIG_DISPLAY_TFT`, `CONFIG_ETH_W5500_ENABLED` and
  `CONFIG_SOFTWARE_EQ`. Every one is on in the published images where the chip supports
  it.

## Related

- [Build environments](../reference/build-environments.md)
- [Architecture](../reference/architecture.md)
