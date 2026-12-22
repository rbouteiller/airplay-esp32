# Differences from upstream `35be6fc`

This tree is a personal fork of [`rbouteiller/airplay-esp32`](https://github.com/rbouteiller/airplay-esp32)
(0.3.0 base) plus a native ESP32-C5 board definition, tuned on an
ESP32-C5-WROOM-1-N16R8 module driving a MAX98357A.

Everything below was found by measuring the device, not by reading the code, so
the notes include the symptom that led to each change.

## Board

* `config/sdkconfig.defaults.c5wroom16` — 16 MB flash, 8 MB quad PSRAM at 80 MHz,
  `IDF_TARGET=esp32c5`, 5 GHz preferred. Select with
  `SDKCONFIG_DEFAULTS="config/sdkconfig.defaults;config/sdkconfig.defaults.c5wroom16"`.

## Networking: IPv4 reassembly was off

Symptom: an AirPlay 2 sender connected, `RECORD` succeeded, and not one audio
packet ever reached the audio task — `pipe=0/N`, `rx=0`, no error anywhere.

`ping -l 1472` passed, `-l 2000` (two fragments) lost 100 %, while the same test
from the PC to the router passed. That pinned it to the device dropping every
multi-fragment datagram: `CONFIG_LWIP_IP4_FRAG` allows sending fragments, but
receiving needs `CONFIG_LWIP_IP4_REASSEMBLY`, which was unset.

* `CONFIG_LWIP_IP4_REASSEMBLY=y`
* `CONFIG_LWIP_IP_REASS_MAX_PBUFS=40` (a 20 KB ALAC packet is 14 fragments)
* `CONFIG_ESP_WIFI_STATIC_RX_BUFFER_NUM=20`

Cost: about 8 KB of internal DRAM (`internal_free` 133 KB → 125 KB idle).

## RTP receive path

* `MAX_RTP_PACKET_SIZE` 2048 → 32768. A 4096-frame 24-bit ALAC packet is
  13–21 KB, so the datagram was being truncated before parsing. The buffer lives
  in PSRAM.
* A truncated datagram now logs a throttled warning instead of vanishing — it
  looks identical to a packet that never arrived.

## ALAC

* **24-bit decode.** A 4096-frame 24-bit frame decodes to 24,576 B, but the
  decoder was handed the pipeline's int16 slot (16,384 B). `esp_alac_dec`
  reported that as a plain error the wrapper swallowed into `-1`, so every
  packet was dropped with no log line at all. ALAC now decodes into a PSRAM
  scratch sized for 4-byte samples and folds the samples down to int16 by
  taking the high half. The fold is little-endian, which is what the codec
  writes: before the scratch existed the int16 slot went straight into
  `esp_alac_dec_decode()` and played, so byte 0 of a sample is its LSB.
  Getting this backwards turns every sample into its byte-swapped twin and the
  output into full-scale noise — which is what it sounded like until 0.3.12,
  on AirPlay 1 only, because the AAC path never touched it. A byte count that
  is not a whole number of interleaved samples is now logged and the frame
  dropped rather than played as noise.
* Sample width is taken from the magic cookie bit depth, because
  `esp_alac_dec` returns `frame_size = 0` and the old stride inference degraded
  to 2 bytes per sample. That also made the old `frame_size` cross-check dead
  code — it could never fire, so a width mismatch had no way to announce
  itself.
* The SDP format is cached and reused by `SETUP`, so an ALAC `frame_size` from
  SDP survives instead of falling back to 352. `SETUP` no longer forces the
  encoder to ALAC when the SDP says otherwise.

## Engine

* Re-cutting the block size on an empty pool no longer bumps the epoch. The bump
  used to invalidate the first frames after a switch, which is a stall.
* `/api/status` exposes `diag.spf`, `diag.pool_samples`, `diag.capacity`,
  conceal counters, `blocks_rejected`, `queue_drops` and `gate_drops`.

## Resource monitor and WebUI

* `main/util_stats.c` — 1 fps sampler for CPU, internal RAM, PSRAM, pipe depth
  and pipe capacity, with 30 s (and longer) history. The same numbers are
  printed in the existing `util:` log line
  (`cpu peak beats loop ram psram pipe stall spf`), so a serial log alone is
  enough to diagnose a stall.
* WebUI: Windows-monitor style plot grid, a Settings section in the toolbar
  (`settings.html`), a log viewer (`logs.html`), and `POST /api/util/log` to
  toggle the periodic log line.
* Settings that were compile-time constants are now runtime values persisted in
  NVS and editable from the WebUI, e.g. `POST /api/audio/latency`
  (`depth_ms`, `preroll_ms`, `ap2_buffer_kb`) and `POST /api/airplay/model`.

## VU meter on the single WS2812

The one RGB LED doubles as a level meter while playing. What upstream had was a
linear-RMS law with a gamma curve and a permanent floor glow; what is here now
is a meter that behaves like the instrument it imitates.

* **Ballistics.** IEC 60268-17 / ASA C16.5 movement: 300 ms to 99% of a step,
  1.1% overshoot, and the same 300 ms on the way down. Implemented as a
  TPT state-variable filter at `fc = 2.19 Hz`, `zeta = 0.82`, driven by the
  measured update interval so a late tick bends the response no more than a
  prompt one. Note `g = tan(pi*fc*T)`: the half-angle prewarp is what makes it
  300 ms instead of 133 ms.
* **Scale.** Straight dB, averaged (not peak) detection, floor and ceiling in
  tenths of dBFS, default -30 / 0. No floor glow: at the floor the die is dark.
* **Detection.** The rectified average is accumulated over the whole update
  period and settled at 30 Hz, instead of sampling one buffer out of four.
* **Weighting.** `POST /api/led/vu {"weight": 0|1|2}` picks flat, K (BS.1770
  high shelf 1681.97 Hz +3.9998 dB, high pass 38.14 Hz) or A (IEC 61672, six
  analog poles via the bilinear transform). Coefficients are designed at the
  actual output rate at runtime and normalised so 1 kHz is 0 dB, which keeps the
  floor/ceiling endpoints meaning what they say. Flat is what the VU standard
  specifies; K is the useful default on music, A is there because the curve is
  a standard people recognise.
* `GET /api/led/vu` returns `floor_db10`, `ceil_db10`, `weight`, plus `norm`
  (bar position) and `db10` (the dBFS that produced it), so the scale can be
  checked from a shell instead of by eye.

Two things worth remembering from building this:

* A cascade of biquads normalised by dividing every numerator by the same
  `g` ends up `g^n` loud — take the n-th root, or 1 kHz lands 0.44 dB off.
* The weighting branch must scale int16 samples by 1/32768 like the flat branch
  does. Miss it and the meter reads 90 dB high, which looks exactly like a
  threshold bug: the bar sits pegged at full.
* Cost is not free. ESP32-C5 is RV32IMAC with **no FPU**, so float biquads go
  through libgcc soft-float: measured on one AAC stream, flat 460‰, K 639‰,
  A 802‰ of one core. A fixed-point (Q30) biquad would take most of that back.

The boot-time colour sweep (RED, GREEN, BLUE, WHITE, 2 s each, logged with
uptime) is kept deliberately: a board frozen on one colour hung after that step,
and a board that never lights up hung before the strip came up.

### Fixed point, and what it cost

The C5 is RV32IMAC: no FPU, so every float operation is a libgcc soft-float
call, and the meter runs on every sample. Two K sections measured as +109 per
mille of one core, four A sections as +342 (against a 460 per mille baseline
while decoding AAC). On a single 240 MHz core that is not a rounding error, so
the weightings now run on integers:

* coefficients designed in float as before (RBJ, normalised to 1 kHz by the
  n-th root of the cascade gain), then quantised to Q28 int32. Q30 does not
  fit: the shelf's `b1` is -2.41 and int32 runs out at 8.0 in Q28 terms.
* state carries 14 extra bits below one int16 LSB, in int64. It has to: the
  K high pass sits at 38 Hz where `1 + a1 + a2` is 3e-5, so anything quantised
  *inside* its recursion comes out multiplied by ~33000. At plain LSB
  resolution that showed up as a +1.1 dB reading (worst 4.3 dB at 40 Hz); with
  14 extra bits the worst deviation against the float design is 0.001 dB over
  40 Hz - 12 kHz, both curves.
* rounding shifts, not truncating ones, for the same reason.
* rectification accumulates in int64 and divides once per 30 Hz update.

Measured on the device, same stream, medians of 14 one-second samples,
alternating flat/K/A to cancel drift: flat 123, K 156, A 189 per mille. That is
+34 for K and +66 for A, i.e. roughly 17 per mille per section against 55
before, and about 95 per mille (9% of the core) back on an active stream. The
die temperature does not move measurably - a tenth of the core is under 10 mW -
but the headroom at the 10 s playout peaks is what it is really buying.

## Die temperature

`/api/status` -> `util.temp_c` (also `soc=xx.xC` on the per-second util line)
reports the on-chip sensor, installed at start-up with a -10..80 degC range and
read every fifth pass. It is the only thermal datum the firmware has: the board
runs with no margin to spare, and "warm to the touch" is not a measurement.

## mDNS

The advertised model identifier is configurable (`POST /api/airplay/model`).
The sending device picks the artwork from it, so this is the knob for "what icon
do I appear as"; it defaults to the C5 module name rather than a HomePod.

## Known issues, unfixed

* **AP1 anchors.** Pushing a stream with pyatv over RAOP v1 makes the device log
  `Anchor set: rtp=… lead=4006849917329 ms ptp_locked=0` — a lead of ~4.0e12 ms,
  i.e. the NTP domain leaking in. The renderer then decides the audio is not
  due yet: the pool fills to 100 % and stays there (`drift_steps=0`,
  `conceal_events=0`) while silence is output. L16 and ALAC behave the same, so
  it is not codec specific. Not reproduced with a real AirPlay sender.
* **Epoch churn on teardown.** `handle_teardown` and `rtsp_server.c` each call
  `audio_receiver_stop()`, and `stop()` bumps the epoch in both
  `reset_engine_v2()` and `flush()`, so one disconnect produces four epochs
  within 20 ms.
* `s_sdp_format` is a global cache; a sender that skips `ANNOUNCE` and goes
  straight to `SETUP` inherits the previous session's format.

## Building

`scripts/build-c5.ps1` (or `scripts/build-c5.sh`) is the whole recipe: it sets
`SDKCONFIG_DEFAULTS` to the two tracked files and `FIRMWARE_VER`, then runs
`idf.py build`. Requires ESP-IDF 6.1 sourced first.

```sh
git clone --recurse-submodules https://github.com/dt-wong/airplay-esp32-c5.git
cd airplay-esp32-c5
. /path/to/esp-idf/export.sh
scripts/build-c5.sh --set-target
scripts/build-c5.sh
```

`--set-target` and `--clean` are one-shot: run them the first time and whenever
the target or the board defaults change. After a `sdkconfig` edit, expect a full
rebuild (about 15 minutes for 1474 targets); incremental builds are ~2 minutes.

`sdkconfig` itself is not tracked — it holds WiFi credentials — so a fresh clone
regenerates it from `config/sdkconfig.defaults*`. The prebuilt binary in
`firmware/` can be flashed without a toolchain at all.