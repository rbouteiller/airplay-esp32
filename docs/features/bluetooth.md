# Bluetooth A2DP

ESP32-based boards can receive audio over **Bluetooth Classic A2DP**, letting any phone,
tablet or laptop stream music without an Apple device. The receiver appears as a standard
Bluetooth speaker with AVRCP metadata and volume control.

!!! warning "ESP32 only"

    Bluetooth Classic exists only on the original ESP32. The ESP32-S3, S2 and C5 have
    Bluetooth LE or nothing at all, so A2DP is not available there. The generic `esp32s3`
    build contains no Bluetooth support.

Every ESP32 build includes Bluetooth, but it is **off until you switch it on**. The Bluedroid
stack used for A2DP is tight on RAM, so a speaker that only plays AirPlay should not pay for
it.

## Turning it on

On the web interface's Overview page, set **Bluetooth** in the Playback card to *Enabled*,
then restart. The setting is stored on the device and takes effect only at the next boot; until
then the status strip lists Bluetooth among the settings waiting for a restart. Turning it off
works the same way.

While Bluetooth is off, the memory that the Bluetooth controller and Bluedroid reserve is
handed back to the rest of the firmware at boot, so the speaker has close to the free RAM of a
build without Bluetooth.

The setting is also available over HTTP: `GET /api/bluetooth/mode` returns
`{"enabled": bool, "restart_required": bool, "pin": "digits"}`, and `POST /api/bluetooth/mode`
with `{"enabled": bool}`, `{"pin": "digits"}` or both changes it.

## How it works

- AirPlay and Bluetooth coexist in the firmware but are **mutually exclusive at runtime**
- When a Bluetooth device connects, AirPlay is suspended automatically
- When it disconnects, AirPlay resumes
- Bluetooth discoverability is disabled during an active AirPlay session, so a stray phone
  cannot interrupt playback
- AVRCP provides volume sync and track metadata (artist, title, album) for the display
- The phone's volume is applied on the DAC where it has a volume control, and otherwise
  in software, where the bottom of the phone's slider is silence
- Bluetooth volume is saved to NVS and restored on reconnect
- Audio goes through the same channel mode and [software EQ](software-eq.md) as AirPlay

The [coexistence state diagram](../reference/architecture.md#runtime-coexistence-rules)
shows how the two protocols hand off to each other.

## Pairing

The device advertises the same name as your AirPlay device name, which you set in the web
interface. Pairing uses a fixed PIN, set under **Bluetooth pairing PIN** in the Playback card
of the Overview page: 1 to 16 digits. A new PIN applies to the next device that pairs,
without a restart, and devices already paired keep working. It can be set while Bluetooth is
switched off, ready for when it is turned on.

Until you set one, the PIN is the build's default, `05032026` (`0000` on the SmartAmp), which
is `CONFIG_BT_PIN_CODE` under **Bluetooth Configuration** in `menuconfig`.

Secure Simple Pairing (SSP) can optionally be enabled for Bluetooth 2.1+ devices, which
uses numeric confirmation instead of a PIN. SSP needs a display to show the confirmation
number, and that is not implemented yet.

## Build configuration

Bluetooth comes from `config/sdkconfig.defaults.esp32`. No build chain names it: ESP-IDF loads
`<defaults file>.<target>` straight after each defaults file it is given, so it follows
`config/sdkconfig.defaults` on every ESP32 build, a [custom board](../boards/custom.md)
included, and a board's own defaults can still override it. A board that must not carry
Bluetooth at all can set `CONFIG_BT_ENABLED=n` in its own defaults file.

Boards sold in both an ESP32 and an ESP32-S3 revision, such as the
[Esparagus Audio Brick](../boards/esparagus-audio-brick.md) and Louder, have Bluetooth on the
ESP32 revision only. There is nothing to enable on the S3 revision.

## Buttons over Bluetooth

Unlike AirPlay, [hardware buttons](buttons.md) work fully over Bluetooth regardless of
protocol settings, because AVRCP passthrough carries play/pause and track-skip commands
natively.
