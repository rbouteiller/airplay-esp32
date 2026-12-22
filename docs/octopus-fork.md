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
  scratch sized for 4-byte samples and folds big-endian samples down to int16
  (the high half — for 24-bit masters that is bit-exact with 16-bit content).
  A bit-depth/byte-count mismatch is logged and the frame dropped rather than
  played as noise.
* Sample width is taken from the magic cookie bit depth, because
  `esp_alac_dec` returns `frame_size = 0` and the old stride inference degraded
  to 2 bytes per sample.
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