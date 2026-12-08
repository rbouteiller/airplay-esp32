# Seeed XIAO ESP32-C5

The Seeed XIAO ESP32-C5 is a RISC-V board with 8 MB flash, 8 MB PSRAM and **dual-band
WiFi 6**, which makes it attractive where 2.4 GHz is congested. Wire an external I2S DAC
such as a PCM5102A.

!!! warning "No Bluetooth A2DP"

    The ESP32-C5 has Bluetooth LE only, not Bluetooth Classic, so A2DP audio is not
    available on this board.

## Default I2S pins

| Function | GPIO | XIAO label |
| --- | --- | --- |
| Bit clock (BCK) | 8 | D8 |
| Word select (WS / LRCK) | 10 | D10 |
| Data in (DIN) | 9 | D9 |

Change them on the device's **Hardware** page (`i2s.bck`, `i2s.ws`, `i2s.dout`) — see
[custom board configuration](custom.md).

The firmware compensates for a PCM5102A with its normal filter (FLT low), 22 samples. With
another DAC, pick its preset in `dac.delay` on the Hardware page, or calibrate with the
output latency trim on the Configuration page.

## Building

Prebuilt stable and beta firmware are available from the
[browser installer](../getting-started/flashing.md#generic-boards).

=== "PlatformIO"

    The PlatformIO platform and toolchain are pinned in
    `platformio.ini` and downloaded automatically on the first build — no extra setup needed.


    ```bash
    pio run -e esp32c5-xiao -t upload
    pio run -e esp32c5-xiao -t uploadfs
    ```

=== "ESP-IDF"

    ```bash
    idf.py --preset esp32c5-xiao build
    idf.py --preset esp32c5-xiao -p /dev/ttyUSB0 flash monitor
    ```

!!! note "Press RESET if nothing happens after flashing"

    Flashing over the USB-C port can leave the C5 in its bootloader: no setup Wi-Fi
    network appears and the serial monitor stays silent. The PlatformIO environment opens
    the monitor without toggling RTS/DTR, so it cannot reset the board either. Press
    **RESET**, or unplug and reconnect the board, and it boots the firmware.

## Related

- [Build environments](../reference/build-environments.md)
- [Custom board configuration](custom.md)
