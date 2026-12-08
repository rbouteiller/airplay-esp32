# SqueezeAMP

The [SqueezeAMP](https://github.com/philippe44/SqueezeAMP) is an ESP32 board with a
TAS575xx (combined DAC and Class-D amplifier). Connect speakers
directly to the board.

## Flashing

=== "Browser"

    Use the SqueezeAMP installer on the [flashing page](../getting-started/flashing.md).

=== "PlatformIO"

    ```bash
    # AirPlay + Bluetooth A2DP
    pio run -e squeezeamp -t upload
    pio run -e squeezeamp -t uploadfs
    ```

=== "ESP-IDF"

    ```bash
    idf.py --preset squeezeamp build
    idf.py --preset squeezeamp -p /dev/ttyUSB0 flash
    ```

    `idf.py flash` also writes the SPIFFS `storage` partition from `data/`, so the
    captive-portal pages are present on first boot.

## Build variants

| Environment | Flash | Bluetooth | Notes |
| --- | --- | :-: | --- |
| `squeezeamp` | 8 MB | yes | Prebuilt binary published |

Bluetooth is compiled in but off until you
[switch it on in the web UI](../features/bluetooth.md#turning-it-on). There is no build for
a 4 MB SqueezeAMP.

## What the build configures

The SqueezeAMP build is the ESP32 firmware with the `squeezeamp` board preset
(`config/boards/squeezeamp.json`) as its default. The preset selects the TAS57xx DAC
driver (`dac.type: tas57xx`) and sets the I2S, I2C, S/PDIF, mute, fault and LED pins;
all of them can be changed on the Hardware page — see
[custom board configuration](custom.md).

## Hybrid flow DSP

The SqueezeAMP's TAS5754M has a miniDSP core, so it can run a TI **HybridFlow** process
flow: a full-range stereo chain with EQ, bass enhancement and a compander, or a two-way
bi-amp crossover. The firmware ships the base flows and tunes them live from the
`/hf` page. A freshly flashed board starts on the full-range stereo flow (HF1); the page
switches it to bi-amp or off, and the choice is kept across reboots.

The TAS5754M is the part all of this has been tested on. See
[HybridFlow DSP](../features/hybridflow.md) for the flows, the tuning workflow and the
file layout.

!!! note

    HybridFlow needs a TAS57xx with a miniDSP. The driver detects the chip family at boot
    and skips flow loading on TAS578x devices, which have no DSP core.

See [SPIFFS filesystem](../reference/spiffs.md) for the file management API.

## Related

- [HybridFlow DSP](../features/hybridflow.md)
- [Bluetooth A2DP](../features/bluetooth.md)
- [Build environments](../reference/build-environments.md)
