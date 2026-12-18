# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

ESP32 AirPlay 2 Receiver — firmware that turns ESP32/ESP32-S2/ESP32-S3/ESP32-C5/ESP32-P4 boards into AirPlay 2 speakers. Supports ALAC and AAC decoding, Bluetooth A2DP (ESP32 only), USB Audio Class in both directions, S/PDIF, W5500 Ethernet (Esparagus Audio Brick), OLED/TFT displays, hardware buttons, and OTA updates. The documentation site also lives in this repo, under `docs/`.

**Every supported board must have PSRAM.** A module without it will not run this firmware — the jitter buffer, the AAC decoder's scratch and the timeline all live in external RAM.

## Build & Flash

**PlatformIO** (recommended):
```bash
pio run -e <env> -t build          # Build firmware
pio run -e <env> -t upload          # Build + flash via USB
pio run -e <env> -t monitor         # Serial monitor (115200 baud)
pio run -e <env> -t uploadfs        # Flash SPIFFS from data/
pio run -e <env> -t menuconfig      # Kconfig configuration
```

**ESP-IDF** (native):
```bash
source /path/to/esp-idf/export.sh
idf.py --preset <env> build                          # output in build/<env>/
idf.py --preset <env> -p /dev/ttyUSB0 flash monitor
```

`CMakePresets.json` and the board envs of `platformio.ini` are **generated** from `config/targets.json` by `python3 scripts/targets.py presets` (`check` fails CI if they drift): one preset per image and per board. **Always name the preset**: without `--preset`, `idf.py` silently uses the first one (`esp32`) — its target, build directory and sdkconfig — even alongside `set-target` or `-DSDKCONFIG_DEFAULTS`. IDF ignores `inherits`, so every preset is spelled out in full. idf.py's target check still reads a leftover root `sdkconfig`, so delete one from a pre-preset build if it reports a target mismatch. A build directory configured before the board-config change can hold a stale `SDKCONFIG_DEFAULTS` naming a deleted file: delete the directory. The same goes for PlatformIO's `sdkconfig.<env>` in the project root: one generated before the change keeps the drivers that board did not use switched off ("Default value for DAC_TAS58XX in sdkconfig is n but it is y according to Kconfig"), so delete it.

## Images, boards and the board config

**Kconfig decides what an image can drive; the board config decides which board it is on.** There is one compiled image per chip — `esp32` (8 MB, Bluetooth), `esp32s2` (4 MB), `esp32s3`, `esp32s3-uac` (USB speaker), `esp32s3-usb` (USB source, CI only), `esp32c5`, `esp32s31` and `esp32p4` (not in CI) — plus `esp32s3-jtag` in PlatformIO. Every image compiles in every DAC driver (`CONFIG_DAC_TAS57XX/TAS58XX/PCM51XX/ES8311/ES8388`, all default y), the OLEDs (`CONFIG_DISPLAY_OLED`), the ST7789 + LVGL on the S3 (`CONFIG_DISPLAY_TFT`, LVGL fonts in `sdkconfig.defaults.esp32s3`), W5500 (`CONFIG_ETH_W5500_ENABLED`), S/PDIF, LEDs and buttons. The software EQ is on in the S3, S31 and P4 chip defaults. There is no 4 MB ESP32 image any more (SmartAmp, WROVER devkit): with Bluetooth it did not fit.

A **board** is an image with a default board preset stamped in (`-DAIRPLAY_BOARD=<id>` or a path to a `.json`), and nothing else differs: board builds share their image's objects, and CI relinks per board (`scripts/ci_build_image.sh`). `config/targets.json` lists the images and boards, which are published (`"publish"`, needs `docs/firmware/<name>.json`) and which a PR stamps (`"core"`). Board names keep the old environment names (`louder-esp32-s3`, `esparagus-audio-brick-dual-uac` → preset `esparagus-audio-brick-dual-dac` on `esp32s3-uac`, ...).

**The board config** (`components/board_config/`): presets are `config/boards/<id>.json` (id = file name, `chip` filters them per image), compiled in by `scripts/gen_board_presets.py`. The field table `k_fields` in `board_config_json.c` is the schema: pins (-1 = none), `output` (i2s|spdif), `i2s.bits` (16|32), `dac.type/addr/enable/pdn[2]/mute/fault/jack/pbtl/gain_unknown_supply/max_volume/delay/delay_q4`, `spi`, `ethernet`, `display`, `led`, `buttons`, `touch`, `usb_pd`, and `support` (board-specific code, e.g. `waveshare-s3-lcd154`). `board_config_check()` validates pins against the chip and each other. NVS namespace `board` holds `preset`, `src` (image default or user) and `custom` (only the diff from the preset). On boot `board_config_init()` (straight after `settings_init()`) stores a non-generic image default if nothing is stored, switches when a *different* non-generic image default is flashed over an image-sourced choice (erasing `custom` from NVS with it, since those changes belong to the old preset), and keeps a user's choice. Changes take effect on restart (`board_config_restart_pending()` → "Board" in the restart list). The Hardware page (`/hardware`, `data/www/hardware.html`) edits it through `GET/POST /api/board`, `GET /api/board/preset?id=`, `POST /api/board/reset`; `drivers` in the GET tells the page what the image has.

**Everything that used to be a per-board Kconfig pin or switch is now a board-config field**: `CONFIG_DAC_ENABLE_GPIO` → `dac.enable`, `CONFIG_DAC_PDN_GPIO` → `dac.pdn`, `CONFIG_SPKFAULT_GPIO` → `dac.fault`, `CONFIG_TAS58XX_FORCE_PBTL` → `dac.pbtl`, `CONFIG_TAS58XX_ANALOG_GAIN_UNKNOWN_SUPPLY` → `dac.gain_unknown_supply`, `CONFIG_HUSB238A_MAX_VOLTS` → `usb_pd.max_volts`, `CONFIG_I2S_32BIT_OUTPUT` → `i2s.bits`, `CONFIG_AUDIO_OUTPUT_SPDIF` → `"output": "spdif"`, `CONFIG_DAC_PLAIN_DELAY_*` → `dac.delay`, `CONFIG_TAS57XX_MAX_VOLUME` → `dac.max_volume`, and `CONFIG_DAC_CONTROLS_VOLUME` → `dac_controls_volume()`, true for any DAC type but `none`. Code that once tested `CONFIG_DAC_TAS58XX` to mean "this board has a TAS58xx" must test `board_config_get()->dac.type` instead: the Kconfig only means the driver is in the image. The EQ policy is `audio_eq_role()` (OFF / SOFTWARE for a non-DSP DAC on I2S / AB on a TAS58xx), in one place.

**Bluetooth**: every ESP32 build has A2DP, off until switched on in the web UI. Bluetooth Classic only exists on the original ESP32. The Bluetooth Kconfig comes from `config/sdkconfig.defaults.esp32`, which no chain names: ESP-IDF loads `<file>.<target>` straight after each defaults file it is given, so every image's chain is just `config/sdkconfig.defaults` (+ `.uac`/`.usb`), and the chip file follows automatically.

## Architecture

```
main/
├── main.c                  # Entry point — initializes NVS, WiFi, starts AirPlay services
├── settings.c              # NVS persistence for device name, WiFi credentials, volume
├── audio/                  # Audio pipeline
│   ├── audio_receiver.c    # RTSP session manager — orchestrates streams (buffered/realtime)
│   ├── audio_stream.c      # Base stream abstraction
│   ├── audio_stream_buffered.c   # AirPlay 2 AAC (deep jitter buffer)
│   ├── audio_stream_realtime.c     # AirPlay 1 ALAC (low latency UDP)
│   ├── audio_decoder.c     # ALAC and AAC decoders
│   ├── audio_decode_worker.c # Decoder task fed from the receive path
│   ├── audio_buffer.c      # Decoder scratch space (the sorted PCM ring is gone)
│   ├── audio_timeline.c    # RTP-addressed PCM store — holds the decoded audio
│   ├── audio_engine_v2.c   # Owns the epoch, timeline, clock map and scheduler
│   ├── audio_scheduler.c   # Anchor/preroll/play/pause/recover state machine + drift servo
│   ├── audio_clock_map.c   # Sender time ↔ RTP mapping (PTP, or NTP for AP1 and NTP-timed AP2)
│   ├── audio_epoch.c       # Generation counter that invalidates stale work
│   ├── audio_timing.c      # Clock plumbing shared by the streams
│   ├── audio_latency.c     # Output latency: DMA depth + FIFO + resampler + DAC + trim
│   ├── audio_resample.c    # Sample rate conversion (44.1→48kHz)
│   ├── audio_output.c      # I2S output
│   ├── audio_output_cursor.c # Depth queued ahead of the next write, from the IDF TX queue (no IDF deps)
│   ├── audio_eq.c          # Software EQ (/bq page) for DACs without a DSP
│   ├── audio_output_spdif.c # S/PDIF output
│   ├── audio_output_usb.c  # USB audio *source* — board enumerates as a mic
│   ├── usb_audio_sink.c    # USB audio *sink* — board enumerates as a speaker
│   ├── audio_crypto.c      # AirPlay encryption
│   └── a2dp_sink.c         # Bluetooth A2DP sink
├── rtsp/                   # RTSP protocol server
│   ├── rtsp_server.c       # RTSP connection handler
│   ├── rtsp_conn.c         # Connection management
│   ├── rtsp_handlers.c     # RTSP method handlers (OPTIONS, SETUP, PLAY, etc.)
│   ├── rtsp_crypto.c       # RTSP-level encryption
│   ├── rtsp_fairplay.c     # Apple FairPlay integration
│   └── rtsp_rsa.c          # RSA crypto
├── hap/                    # HomeKit Accessory Protocol
│   ├── hap.c               # Core HAP: long-term key, device ID, pi/psi UUIDs
│   ├── hap_pair_setup.c    # Pairing setup (SRP; transient M1-M4, HomeKit M1-M6)
│   ├── hap_pair_verify.c   # Pair verify (Ed25519), checks stored controllers
│   ├── hap_pair_manage.c   # /pair-add, /pair-remove, /pair-list
│   ├── hap_pairings.c      # NVS store of HomeKit controllers + /configure state
│   ├── hap_crypto.c        # HAP encryption
│   └── srp.c               # SRP-6a key exchange
├── plist/                  # Apple Property List parsing
├── sendspin/               # Sendspin player role (Kconfig-gated, experimental)
│   ├── sendspin.c          # WebSocket endpoint, protocol state machine, mDNS
│   ├── sendspin_time.c     # Server clock estimator (offset + skew least-squares fit)
│   └── sendspin_player.c   # Re-blocks chunks into its own audio_engine_v2 timeline
├── usb/                    # TinyUSB composite device (UAC + HID transport controls)
├── network/                # Network stack
│   ├── wifi.c              # WiFi AP+STA, captive portal, auto-reconnect
│   ├── ethernet.c          # W5500 SPI Ethernet driver
│   ├── mdns_airplay.c      # mDNS AirPlay service advertisement
│   ├── ptp_clock.c         # Precision Time Protocol clock
│   ├── ntp_clock.c         # NTP timing client (AP1, NTP-timed AP2)
│   ├── web_server.c        # HTTP config/control server
│   ├── ota.c               # OTA firmware updates
│   ├── dns_server.c        # Captive portal DNS
│   └── log_stream.c        # Remote log streaming
├── dacp_client.c           # DACP (Digital Audio Control Protocol) — button/remote commands
├── playback_control.c      # Unified playback control abstraction
├── playback_events.c       # Per-source playback state, fanned out as an aggregate
├── bt_coex.c               # Frees the Bluetooth stack's DRAM when AirPlay takes over
├── spiram_task.h           # Task-creation wrappers (stacks must stay in internal RAM)
├── buttons.c               # Hardware button input with debounce + auto-repeat
└── led.c                   # LED status indicator

components/
├── dac/                    # Abstract DAC API (Kconfig-selected implementation)
│   └── dac.c               # Dispatch layer → TAS57xx or TAS58xx driver
├── dac_tas57xx/            # TI TAS57xx (TAS5756/5754/5751) DAC driver with hybrid flow DSP
├── dac_tas58xx/            # TI TAS58xx (TAS5825M/TAS5805M) driver with on-chip DSP + biquad chains
├── dac_es8311/             # Everest ES8311 codec driver
├── husb238a/               # HUSB238A USB-PD trigger: asks a USB-C charger for up to 20 V
├── display/                # Display drivers
│   ├── display.c           # Common display API
│   ├── display_st7789.c    # ST7789 TFT with LVGL 9 rendering (ESP32-S3)
│   └── display_select.c    # Picks OLED or TFT from the board config
├── board_config/           # Run-time board config: presets, NVS, JSON parse/validate
├── boards/                 # The one board core, for every board, + partition tables
│   ├── board_core.c        # iot_board_init/deinit: buses, DAC, USB-PD, monitor, from the board config
│   ├── board_bus.c         # I2C/SPI bus setup, stuck-bus recovery, UART0 pin release
│   ├── board_gpio.c        # Mute, PDN cycling, enable-pin DAC, mute on abort()
│   ├── board_monitor.c     # Fault and headphone-jack lines
│   └── support_waveshare_s3_lcd154.c # Power latch, battery, touch: the one board-specific file
├── spiffs_storage/         # SPIFFS filesystem mount (stores web pages + DSP configs)
├── audio-resampler/        # sinc-based audio resampler (44.1→48kHz)
└── board_utils/            # Board-level utilities
```

## Key Conventions

- **PSRAM is not optional**: `CONFIG_SPIRAM=y` is set once, in the base `config/sdkconfig.defaults`, the board files only pick the mode and speed (`CONFIG_SPIRAM_MODE_OCT` on the S3, the P4's only mode, HEX, by default, and quad elsewhere).
- **CMake/Kconfig**: Kconfig selects capabilities only (see the board config section above). Requirements are scanned before Kconfig is loaded (`CMAKE_BUILD_EARLY_EXPANSION`), so `PRIV_REQUIRES` must be unconditional; only `IDF_TARGET` may gate them. `-Wl,--wrap=abort` is added globally by `components/boards/CMakeLists.txt` (mute on panic).
- **A board without an I2C DAC can still register one.** `dac_ops_t` (`components/dac/include/dac.h`) doesn't require I2C — for `dac.type: none` with a `dac.enable` pin, `board_core.c` registers `board_enable_pin_dac_ops`, whose `set_power_mode` drives that pin (SD_MODE on the MAX98357A boards, UNMUTE on the PCM5100+TPA31xx Amped boards) from aggregate `playback_events` play/pause/disconnect, the same events that power a TAS58xx over I2C. `dac.pdn` is different: pulsed low then held high once at boot. Drivers read their wiring from `dac_hw()` (`dac_set_hw()` before `dac_init()`), never from Kconfig.
- **Component structure**: Each component has its own `CMakeLists.txt` with `idf_component_register()`.
- **Git submodules**: `u8g2` (OLED graphics) and `u8g2-hal-esp-idf` (ESP-IDF HAL for u8g2) are submodules — always clone with `--recursive`.
- **SPIFFS**: `data/` directory contents are flashed to SPIFFS. `data/www/` = web UI, `data/hf/` = DSP binaries. Only the `base-hf<n>-<rate>.bin` hybrid-flow bases are tracked (HF1, HF3 and HF4 at 44.1/48 kHz, built with `hybridflow_convert_cfg.py --bin --i2s-16bit`); tuned PPC3 dumps are user-supplied and deliberately untracked. Both staging paths drop a DAC family's `hf/` files only when its driver is off: CMake tests the resolved `CONFIG_DAC_TAS57XX`/`TAS58XX`, and `scripts/pio_stage_spiffs.py` reads `sdkconfig.<env>` (or the defaults layers plus their chip file) and excludes only on an explicit `=n` / `is not set`, since no defaults file names the drivers any more.
- **TAS57xx HybridFlow**: a part with a miniDSP boots on HF1. With no working flow it may run on flash (none, or one the wiring forbids), `tas57xx_install_default_flow()` installs `base-hf1-<rate>.bin` over it (unless switched off), or `base-hf4-<rate>.bin` on a bridged primary, which is always held on HF4 and cannot be switched off: HF4's own L+R mix is what lets the I2S feed stay stereo for every other amp, so `dac_tas57xx_mixes_to_mono()` makes the channel mode both in-DSP and locked. Only with no HF4 base does a bridged board fall back to the ROM program and a software L+R sum (`s_bridged_sum` in `audio_output.c`). A flow is identified by a CRC-32 of its program-RAM writes (`tas57xx_known_programs`; the program is identical at every rate, only coefficients differ), falling back to the bi-amp mixer test for an unknown program. `/hf` offers off, HF1 and HF3 (`POST /api/hf/flow` `{"flow":0|1|3|4}`), or off and the mono HF4 on a bridged primary (`dac.pbtl`), which never runs a stereo flow: `tas57xx_flow_allowed()`. A bridged primary also gets P0-R42 = 0x12 (both bridges on the left channel) and P0-R60 = 0x01 (A's volume follows B, one register write), since two volume writes left paralleled bridges at different levels long enough to trip the overcurrent fault; off leaves a `tas57xx_fw.off` marker so the default does not come back, and selecting a flow removes it. A new SPIFFS image clears both. `/api/system/info` `hf_supported` (TAS57xx board config and a miniDSP part, `dac_tas57xx_has_minidsp()`, bridged or not, base on flash or not) is what the shell's nav link follows, so the page stays reachable while the flow is off; with no base for an allowed flow at the current rate, its Speaker configuration card uploads one through `/api/fs/upload` as `base-hf<n>-<rate>.bin`; `hf1_supported`/`hf3_supported`/`hf4_supported` still mean "that flow is loaded". HF4's editable map is only its EQ (`tas57xx_hf4.c`: pre-DBE words 220/225/230, post-DBE 85–105, numerator first) through `/api/hf4` (+ `/commit`, `/revert`, saved as `hf4.cfg`); a base writes some slots twice, and a patch rewrites every copy.
- **Board teardown tries every step**: `iot_board_deinit()` carries on past a failed step and returns the first error, forgetting a handle only once it is released, so a DAC that will not detach keeps its I2C bus but cannot pin the display bus or SPI, and the next `iot_board_init()` retries what is left.
- **Web UI**: separate pages (`/` Overview, `/config` Configuration, `/network`, `/bq`, `/hf`, `/hardware`, `/logs`) served from SPIFFS through `STATIC_FILES` in `web_server.c`. Each loads `/shell.js` as the first thing in `<body>`; it draws the navigation, the status strip (polls `/api/status` every 5 s: link, now playing, volume, pending-restart list), the restart banner and the log drawer, and gives pages `Shell.get/post` (one request at a time: the server has 3 sockets), `Shell.info()`, `Shell.tick()` and `Shell.refresh()`. `app.css` styles Overview, Configuration and Network; the shell styles itself (`sh-` classes) so `bq.html`/`hf.html` keep their own CSS. A setting that needs a restart belongs in the `restart` list of `status_handler`. Pages and firmware update separately (app OTA leaves SPIFFS alone), so feature-detect from `/api/system/info`.
- **Audio pipeline**: receiver → decode worker → **RTP-addressed timeline** → scheduler → AudioOutput (I2S/SPDIF/USB). Both the buffered (AAC) and realtime (ALAC) paths now run through engine v2; the old sorted PCM pool is gone. The scheduler anchors on the sender's clock (PTP for AirPlay 2; NTP for AirPlay 1 and for AirPlay 2 senders that ask for it), prerolls, then closes a drift servo against the DMA play position.
- **Bluetooth is a run-time setting, like Sendspin**: `settings_bt_enabled()` (NVS `bt_en`, default off) is fixed at boot; `settings_bt_enabled_configured()` is what is stored, and the two differ only until a restart, which `status_handler` reports as "Bluetooth" in its `restart` list. `/api/bluetooth/mode` reads and sets it, along with the legacy pairing PIN (`{"pin"}`, NVS `bt_pin`, 1–16 digits, `CONFIG_BT_PIN_CODE` until one is stored), and `/api/system/info` carries `bt_supported`/`bt_enabled`/`bt_active`/`bt_pin`. Unlike the on/off switch, a new PIN is live: `bt_a2dp_sink_apply_pin()` queues it onto `bt_app_task`, where it cannot race a suspend, and `bt_register_profiles()` re-reads it on every stack-up, so a PIN saved while the radio is suspended lands on resume. Switched off, `app_main()` calls `bt_a2dp_sink_release_memory()` (`esp_bt_mem_release(ESP_BT_MODE_BTDM)`) straight after `settings_init()`, which returns the controller's and Bluedroid's `.bss`/`.data` to the heap. After that, **no Bluetooth API may be called, not even a status query**, since that memory may now belong to anything. `a2dp_sink.c`'s entry points return early when the sink never started (no `s_bt_task_queue`). The web server's tighter socket budget follows the setting, not `CONFIG_BT_ENABLED`. The rest of `sdkconfig.defaults.esp32` (Wi-Fi buffer counts, `SPIRAM_MALLOC_ALWAYSINTERNAL`, size optimisation) is compile-time and applies whether or not Bluetooth is on.
- **AirPlay/Bluetooth coexistence**: Mutually exclusive at runtime. BT connection suspends AirPlay; disconnect resumes it. `bt_coex.c` releases the BT stack's DRAM once AirPlay owns the output.
- **Output source indirection**: the playback task in every backend pulls through `audio_output_read_source()` (`audio_output_common.c`), which defaults to `audio_receiver_read` until something calls `audio_output_set_source()`. That is how Sendspin renders from its own engine without touching the AirPlay path. `audio_output_stop()` has a weak no-op default there too — only the I2S backend has a real stop, because only it has a DMA channel to hand over.
- **Sendspin**: `CONFIG_SENDSPIN_ENABLE` defaults **on** wherever there is PSRAM, but compiling it in is not the same as running it — `settings_sendspin_enabled()` gates `sendspin_init()`, defaults to off, and only takes effect on a restart, so a board pays none of the ~448 KB until someone turns it on from the web UI (`/api/sendspin/mode`). The symbol survives only as a flash escape hatch for a custom small-flash image. It puts a `/sendspin` WebSocket on the existing web server and advertises `_sendspin._tcp` on port 80. **PCM and FLAC everywhere; Opus on the S3/P4 only** (`CONFIG_SENDSPIN_OPUS`) — on the original ESP32 the decoder's state lands in PSRAM and a 20 ms packet takes ~7.7 ms to decode, which starves the httpd task that decodes it. Opus also needs a far deeper timeline (1024 blocks, 2 MB) because the server meters its queue in *bytes*, so the same budget buys ~10x the duration and anything past the window is rejected and later concealed. Pairing (static PIN via CPace, and the pairing PSK) and in-band re-handshaking are in place, so a session can be authenticated rather than merely encrypted; until a server pairs, the Sentinel PSK keeps it unpaired. It owns a *separate* `audio_engine_v2_t` from `audio_receiver.c`, because the receiver's is deliberately never torn down. Chunks must be re-cut into fixed 512-frame blocks: `audio_engine_v2_push_pcm()` rejects more than `frame_samples`, and `audio_timeline_phase_blocked()` requires block-aligned RTP. **AirPlay outranks it.** `audio_receiver_set_format()`/`audio_receiver_end_session()` drive an edge-triggered activity callback into `main.c`, which calls `sendspin_set_output_available()`; those two are the claim/release pair because both are immediate, whereas `PLAYBACK_EVENT_DISCONNECTED` can sit behind the RTSP DACP grace period for minutes. The release is deliberately *not* on `audio_receiver_stop()`, which also runs for a stream-level TEARDOWN — and that is a pause, so releasing there would have Music Assistant playing out loud the moment the phone pauses. Two more things suppress the release: an RTSP connection being *replaced* (`slot->is_old`) never releases, because `is_old` is set when the replacement claims the session — on its first request that starts audio, before that request (usually its SETUP) runs — and that SETUP already owns the claim; and `on_airplay_audio_active(false)` bails out while Bluetooth or the USB sink is streaming, since it is their `stop_airplay_services()` that ended the AirPlay session in the first place. The AirPlay services now stay up while Sendspin streams, so only the playback task changes hands. Reporting `available:false` on its own leaves the server's queue *stopped*, and a stopped queue never restarts itself — so the takeover also sends a `client/command` `pause` through the controller role and the release sends a `play`, queued rather than sent inline so the tick reports the state first. A gap in delivery is **not** a reason to re-anchor: the anchor still maps server time onto RTP, so `sendspin_player_skip_to()` moves the write position and the timeline conceals the hole. Only a rewind rebuilds the map, because only then has RTP stopped being a continuous function of server time.
- **Sendspin has no cleartext mode.** Only `client/init`, `server/init` and `noise/handshake` travel in the open, as WebSocket *text* frames; everything after the split is a Noise transport message in a *binary* frame whose first decrypted byte is the Sendspin message type. `sendspin_noise.c` implements `Noise_KKpsk2_25519_ChaChaPoly_SHA256` on libsodium primitives — the server is the initiator, the board the responder. The prologue is the **raw wire bytes** of the two init messages, never a re-encoding. Without pairing the PSK is the spec's published **Sentinel** value, so a session is encrypted but not authenticated; `unpaired_access.enabled` is what tells the server we will accept that. Two easy-to-miss details: in a PSK-modified pattern every `e` token does `MixHash` **then** `MixKey`, and `MixKey`/`MixKeyAndHash` reset the nonce counter to 0. Nothing at all may leave the client between `client/init` and the first `server/activate`, not even a `client/time`.
- **One processing path to I2S**: every source goes through `process_pcm()` in `audio_output.c` — channel mode, then the software EQ (`CONFIG_SOFTWARE_EQ`), then software volume (skipped when `dac_controls_volume()`). AirPlay and Sendspin get it from the playback task; USB and Bluetooth sinks call `audio_output_write_pcm()`, which also carries a frame split across a ring-buffer wrap. A source that calls `audio_output_write()` directly skips all three, and must write in the I2S word size. That is 16-bit unless the board config says `i2s.bits: 32` (`s_wide` in `audio_output.c`): then the EQ hands over unrounded float (`audio_eq_process_float()`), the volume is applied at full precision, and the only rounding is into the 32-bit word. 16-bit words are still made in place, bit for bit as before.
- **USB audio, two directions**: `defaults.usb` (`CONFIG_AUDIO_OUTPUT_USB`) makes the board a USB *source* — it appears as a microphone and AirPlay audio leaves over USB. `defaults.uac` (`CONFIG_USB_AUDIO_SINK`) makes it a USB *speaker* — the host plays into the same I2S DAC, which stops the AirPlay services while it streams. The UAC descriptor advertises a single rate, so `CONFIG_UAC_SAMPLE_RATE` must equal `CONFIG_OUTPUT_SAMPLE_RATE_HZ`.
- **Apple Home (HomeKit)**: done the way shairport-sync does it, because that is known to work with the Home app. Features bits 46 and 47 are set, and pair-setup uses `HAP_SETUP_CODE` ("3939") for transient and HomeKit pairings alike. The accessory's HAP identifier is the MAC-style device ID (`hap_get_device_id()`); `/configure` instead returns `pi`, which is derived from the long-term key, as `Identifier`. Unlike shairport-sync, a completed M5/M6 stores the controller as an admin in NVS (namespace `homekit`, 16 slots), and pair-verify checks a *stored* controller's signature. An *unknown* controller is still admitted, because ordinary AirPlay senders verify too. It gets encryption but no admin rights. The Home app does not run a full pair-setup to add the speaker. It encrypts with a *transient* pair-setup and then sends `/pair-add` for the home's controllers over that session. So `/pair-add`, `/pair-remove` and `/pair-list` accept a session that proved the setup code (`setup_code_proven`), a verified stored admin, or anyone while no admin exists. They refuse a verified controller that is unknown or only a user. The first `/pair-add` on a setup-code session *claims* the speaker (`hap_pairings_claim()`): every other pairing is dropped (the access-control state is kept, since `/configure` may come first), so a home the speaker was removed from while offline neither keeps admin rights nor fills the 16 slots. The one exception is time, not identity: within 5 minutes of the last setup-code `/pair-add` (RAM only) it joins the set instead, for a retry or a second connection of the same setup. "Already stored with this key" would be the wrong test, because the same iPhone is usually the first controller added to the next home too. Every store write rolls RAM back and stays silent on a failed flash write, and `/configure` then answers 500. The speaker must also not advertise an Apple model: with `model=AudioAccessory5,1` the Home app never lists it under "More options". `psi` is advertised in **upper case** and `pi` in lower case, as Apple devices do (`derive_uuid()` in `hap.c`): Home matches the AirPlay route to its accessory by `psi`, case and all, and only then does the speaker's Home tile show artwork and controls on the device that is playing (other devices need the MediaRemote relay). Changing the case is a new identity to an existing home: the speaker must be removed and re-added, and if Home's removal never reaches it, `/api/homekit/reset` first. Removing the last admin unpairs the accessory. Turning access control on in `/configure` sets status flag bit 10 (`airplay_status_flags()`); the store's change callback pushes that and `acl` into the mDNS TXT records without a restart. The access-control level is advertised, not enforced. `/api/homekit` reports the store and `/api/homekit/reset` clears it.
- **Output latency is a sum, not a constant** (`main/audio/audio_latency.c`): every block is scheduled for live DMA depth + I2S FIFO + resampler group delay (when active) + the common per-output delay + the DAC's delay + the user trim (`/api/audio/latency`, NVS `lat_trim`, ±50 ms, on the Configuration page). The trim applies live: the scheduler sees the playout instant move, and the drift servo eases a change under its step threshold (`DRIFT_STEP_MS`, 5 ms) while a larger one is one faded step. A driver reports its DAC's delay through `dac_ops_t.output_delay_q4` (1/16 samples) only where a datasheet gives one — cite the table; NULL or `DAC_OUTPUT_DELAY_UNKNOWN` lets the board config's plain-DAC preset (`dac.delay`, default `pcm510x`, the PCM510xA normal filter) stand in. "Output latency:" in the log at each start shows the breakdown.
- **RTSP session ownership is claimed, not taken on accept** (`rtsp_server.c`): a new connection only stops the previous one on its first request that starts or drives audio (`claim_session()`, decided by `rtsp_request_claim()` in `rtsp_claim.c`, host-tested in `tests/rtsp_claim`). `OPTIONS`, `GET /info`, the `/pair-*` requests, `/configure`, `/feedback`, `/command`, `/fp-setup` and `/auth-setup` do not claim (a MediaRemote controller sends `/fp-setup` before its remote-control SETUP, so a sender claims on its SETUP or ANNOUNCE): iOS opens a connection with just `GET /info` when the phone wakes, and an Apple TV home hub probes the speaker with `pair-verify` every few seconds while it adds it. A SETUP with `isRemoteControlOnly` makes the connection a **remote control** (`conn->remote_control_only`: the Home app's add flow, or a second device controlling the one that plays); nothing on it ever claims. It gets an event port of its own (accepted by `rtsp_remote_control_poll()` from its own task), a type 130 stream gets a `streamID` and a data port nobody accepts, any other stream SETUP is refused with 453, and RECORD, TEARDOWN, SET_PARAMETER, FLUSH and the like are answered and ignored. So it never touches the session's event channel (`rtsp_events.c` is one global channel to the device that plays). Status flag bit 11 (DeviceSupportsRelay) and `isGroupLeader=0` are advertised only while the owner's initial SETUP said `senderSupportsRelay`, and `gid`/`gcgl` follow its `groupUUID`/`groupContainsGroupLeader` (`rtsp_session_advert_*`, as shairport-sync's relay does); claiming the session or the owner's cleanup clears them, and `mdns_airplay_refresh_status()` republishes the whole `_airplay` TXT in one announcement. An unclaimed connection closes without touching audio, NTP, PTP or the event port. For the same reason `ptp_clock_clear()` is not in `rtsp_conn_cleanup()`: the PTP clock is global, so only a session owner's cleanup clears it. The claiming connection waits (up to 3 s) for the old client's cleanup, which stops audio, NTP and PTP, to finish before its request runs. Claiming and `server_task`'s choice of slot to reuse share `s_slot_mutex`, and the server never picks the slot that owns the session, so a probe accepted mid-handover cannot stop the new owner. There are four slots (`RTSP_MAX_CLIENTS`): claiming stops only the previous *owner*, never a remote control (the playing iPhone keeps one of its own open beside its session), and a full server evicts a probe first and a remote control last. `CONFIG_LWIP_MAX_SOCKETS` is 24 for the same reason: a playing session and the web UI alone used all of 16.
- **Eth/WiFi failover**: Ethernet preferred at boot; WiFi fallback if no cable. Hot-swap at runtime.
- **Task stacks stay in internal RAM** (`main/spiram_task.h`): flash operations disable the cache, so a stack in SPIRAM trips `esp_task_stack_is_sane_cache_disabled()`. Large *local* buffers are the opposite problem — `CONFIG_ESP_MAIN_TASK_STACK_SIZE` is only 3584 bytes, so anything of that order belongs in a `heap_caps_calloc(..., MALLOC_CAP_SPIRAM)` allocation. Overflowing it corrupts whatever was allocated next, which shows up as unrelated driver failures.

## TAS58xx notes

- **Two parts, one driver.** The model is guessed from the I2C address (0x4C–0x4F → TAS5825M, 0x2C–0x2F → TAS5805M), then confirmed against the die ID in register 0x67; a disagreement is logged as a warning.
- **A TAS5805M has no process flow.** PPC3 dumps are skipped for it (`tas58xx_load_hf()` returns early unless the model is a TAS5825M) and the input mixer refuses anything but stereo: `dac_tas58xx_can_route()` is false, `dac_tas58xx_set_mix()` returns `ESP_ERR_NOT_SUPPORTED`, init drops a stored routing, and `/api/bq` reports the amp as `mix_fixed` so the page greys the control out. Volume, mute and the 15 biquads per channel work on both parts, so the `/bq` web UI is the tuning route for a 5805M.
- **A TAS5805M's biquads run at 96 kHz, not the I2S rate.** Its ROM flow converts every input to 96 kHz (88.2 kHz for the 44.1 kHz family) ahead of the EQ (TI SLOA263A, Process Flow 1), so `bq_design_fs()` designs its sections at `tas5805m_dsp_rate()` and `/api/bq` reports that rate. Designed at the I2S rate instead, every section plays an octave high at 48 kHz. Designed at 96 kHz, our coefficients match the PPC3-generated ones for this part to within 3 LSB. A TAS5825M's sections run at the I2S rate, because its DSP_CTRL (0x46) rate field is left at 00, the input rate. The two parts' 0x46 differ: on the TAS5805M it is undocumented and picks the ROM program (0x01 Flow 1, 0x11 the 48 kHz program), so both init sequences write it explicitly.
- **PPC3 dump filenames**, searched most specific first: `tas5825m_fw<i>-<rate>.bin` → `tas5825m_fw-<rate>.bin` → `tas5825m_fw<i>.bin` → `tas5825m_fw.bin`. The unindexed names only stand in for device 0. `components/dac_tas58xx/ppc3_convert.py` produces them from a PPC3 export.
- **`GET /api/bq/readback` shows what the chip holds.** `dac_tas58xx_bq_readback()` reads every section back out of coefficient RAM (each page's share separately, so a section that crosses a page checks the auto-increment the writes rely on) next to the block the chain designs at the current rate, and the endpoint lists the sections that differ, with the amp's power state, mute and EQ bypass. The chain is written on entering PLAY, so read while playing: an idle amp still holds the last stream's rate.
- **Fault handling.** A clock fault is expected when the I2S clock stops at the end of a track, so it is logged and cleared rather than muting the amplifier; channel and global2 faults still mute. Rev D has no fault line at all and is polled instead.
- **The analog gain follows the supply unless set by hand; the digital gain is the user's.** AGAIN (0x54) sets where digital full scale lands: 29.5 V peak at 0 dB, down to −15.5 dB, and the output clips at about 93 % of PVDD. `dac_tas58xx_clean_db()` gives the analog gain that matches a supply (−11 dB at 9 V, −4.5 dB at 20 V); below about 5.2 V it runs out at −15.5 dB and loud passages clip. With `dac_tas58xx_set_analog_auto()` on and a supply known (`dac_tas58xx_set_supply_mv()`, fed by the HUSB238A callback or the TAS5825M's PVDD readback), the driver writes that gain; while the supply is unknown it plays at the board config's `dac.gain_unknown_supply` (−16, the 5 V level, on the Mini preset). The digital gain (`dac_tas58xx_set_full_volume_db()`, the level AirPlay's full volume maps to) is 0 dB unless set by hand, and nothing moves it for EQ boosts: the EQ page shows the room left. Running the supply match digitally at 0 dB analog left the output stage's own artefacts (faint clicks and a moving noise floor at very low volume) 11 dB higher than needed on 9 V. Automatic voltage (the highest offer up to the board config's `usb_pd.max_volts`) and automatic analog gain are both on unless turned off (NVS `pd_auto`, `again_auto`); setting either by hand turns its own off. Stored: `full_vol` and `analog_gain`, half-dB steps. The supply and both gains are set on the Speaker page (`/`), the digital gain also on `/bq` (`/api/audio/digital-gain` takes `{"db"}`, `{"analog_db"}` or `{"analog_auto": bool}`; `/api/power/usb-pd` takes `{"auto": bool}`). The HUSB238A trigger forgets on power loss and is asked again on every boot, and only for the fixed 5–20 V offers, never EPR.

## Code Quality

**Requirements**: ESP-IDF >= 6.1. CI and PlatformIO use a platform/toolchain matching that minimum.

**Formatting**: LLVM-style, 2-space indent, 80-char column limit. See `.clang-format`.

**Linting**: clang-tidy with bugprone, performance, portability, and readability checks. See `.clang-tidy`.

**Pre-commit hook**: auto-formats staged C/H files with clang-format, runs clang-tidy (requires `build/compile_commands.json`). Install via `git config core.hooksPath .githooks`.

**CI** (`.github/workflows/`), five workflows:
- `ci.yml` — on push to `main`, and on every PR to `main` or `staging`. A `changes` job skips the firmware jobs for a Markdown-only PR; `format-check` (clang-format, the host tests, `scripts/targets.py check`), `lint-check` (clang-tidy via `scripts/lint.sh`, one config per image) and `build` follow. **`ci-gate` is the one required check** — it runs unconditionally and treats skipped as fine, so branch protection does not have to list every matrix job.
- `build.yml` — reusable, and the entry point for the release matrix. `scripts/targets.py matrix <scope>` turns `config/targets.json` into one job per image (images with `"ci": false` are skipped), each running `scripts/ci_build_image.sh`: compile the image once (`-DAIRPLAY_BOARD=`), save it if the image is published, then reconfigure with `-DAIRPLAY_BOARD=<preset>` per board and save each as `airplay2-receiver-<name>.bin` (merged) and `ota-firmware-<name>.bin`. Every scope compiles every image; `core` (pull requests) stamps only boards flagged `"core": true`, `release` (main, staging, tags) all published ones. `fail-fast: false`, so a broken image no longer cancels the rest. The esp-idf-ci-action runs in Docker, so the board list travels as arguments (`stamp`), not env.
- `release.yml` — on a `v*` tag. Refuses to release unless the tag matches `version.txt` and points at a commit on `main`, then publishes the merged binaries.
- `beta.yml` — on push to `staging`. Same matrix (the published names come from `scripts/targets.py published`), published to a rolling `beta` pre-release that is deleted and recreated each time so the tag follows the staging tip. Because the matrix does not fail fast, `publish` runs on `always()` and ships whatever built, warning about each missing target; it only errors when nothing built at all. Fails if `version.txt` on staging is not strictly greater than the latest release, so **bump `version.txt` on staging right after a release**.
- `docs.yml` — `zensical build --strict --clean`, bundles the latest release binaries into `site/firmware/` and the beta ones into `site/firmware/beta/` for the browser installer, and deploys to Pages. **`docs-build` is a required check**, so its `pull_request` trigger is deliberately unfiltered.

A release created with `GITHUB_TOKEN` does not fire the `release` event, so `release.yml` and `beta.yml` both `gh workflow run docs.yml` explicitly. `workflow_dispatch` is one of only two events that escape the recursion guard.

The `pull_request` triggers in `ci.yml` and `docs.yml` are unfiltered on purpose: a required check whose workflow never fires sits "Expected" forever and blocks the merge. Both list `staging` as well as `main`, because **PRs are raised against `staging`** — a branch filter of just `main` means a PR to `staging` gets no checks at all.

**Local tooling** (in `scripts/`):
```bash
scripts/format.sh          # Format all C/H files (excludes u8g2 submodule)
scripts/lint.sh            # Run clang-tidy on all C/H files
scripts/lint.sh --fix      # Attempt to auto-fix clang-tidy issues
```

**Host tests**: `tests/board_config/run.py` (every preset, the JSON parser, diff/round-trip and validation; then `store_test.c` runs the real `board_config.c` against an in-memory NVS and the stand-in headers in `stubs/`: first boot, a board image replacing an image default and its changes, a user's choice surviving a reflash, a save with NVS unavailable), `tests/audio_delay/run.py`, `tests/pcm51xx/run.py` (the PCM512x driver *and* `board_core.c`/`board_bus.c` init/deinit cleanup, with a mocked board config), `tests/tas5805m_rate/run.py`, `tests/ptp_clock/run.py`, `tests/audio_eq/run.py`, `tests/rtp_resend/run.py`, `tests/bplist/run.py`, `tests/hap_pairings/run.py`, `tests/rtsp_claim/run.py` (which requests take the AirPlay session over, and the remote-control SETUP answer), `tests/husb238a/run.py`, `tests/audio_scheduler/run.py`, `tests/i2s_cursor/run.py`, `tests/dac_dispatch/run.py`, `tests/tas58xx_peak/run.py`, `tests/tas58xx_bq/run.py` and `tests/tas57xx_bq/run.py` (HybridFlow biquads, bit-exact against PurePath captures, and the HF4 EQ map against the shipped bases) compile the real driver, TAS5805M filter-rate, PTP filter, EQ, resend-tracker, binary-plist (including `/configure`), HomeKit pairing store and `/pair-*`, USB-PD trigger, scheduler, output-cursor, DAC-delay and latency-sum, filter-peak and TAS58xx filter-design code with the host C compiler, using small mocks where needed, and run in CI's `format-check` job. `i2s_cursor` drives the real output cursor (`main/audio/audio_output_cursor.c`) through a frame-by-frame model of ESP-IDF's I2S TX driver and its buffer queue, for the I2S (8×256) and S/PDIF (22×96) rings at 32/44.1/48 kHz (enable, stalls, stop/restart, a Bluetooth/USB sink handing the ring back, EOFs landing mid-update), each within ±2 frames; the `baseline/` builds of the old cursors must fail. The TAS5805M suite also uses Node.js to check the actual EQ page and driver/UI round trips. `tests/bq_page/run.py` also needs Node.js: it lifts the filter code out of `data/www/bq.html` and checks the page draws exactly what the firmware designs. There is no test framework beyond that; everything else needs testing on hardware.

## Documentation site

The site is built with **Zensical**, not mkdocs — it reads `mkdocs.yml` natively, and mkdocs is not installed.

```bash
python3 -m venv ~/.venvs/airplay-docs
~/.venvs/airplay-docs/bin/pip install -r docs/requirements.txt
~/.venvs/airplay-docs/bin/zensical build --strict --clean   # ~0.5 s
~/.venvs/airplay-docs/bin/zensical serve                    # http://localhost:8000
```

`--strict` turns a broken internal link into a build failure, which is the main thing worth checking locally. A new page **must** be added to `nav:` in `mkdocs.yml` or it is unreachable. Output lands in `site/`, which is gitignored.

VS Code's built-in Markdown preview does not understand `!!!` admonitions or `===` tabs and renders them as code blocks. That is a preview limitation, not a broken page — check with a real build before "fixing" the source.

## Adding a board

A board is a board config, not a build.

1. `config/boards/<id>.json` with its pins, DAC, display and `chip` (see `docs/boards/custom.md`; the schema is `k_fields`). `tests/board_config/run.py` checks every preset.
2. Board-specific *code* (a power latch, a battery gauge) goes in `components/boards/support_<name>.c`, selected by a new `support` enum value — never a board directory or a build of its own.
3. A page under `docs/boards/` **and** an entry in `nav:`.
4. For a board that should ship prebuilt firmware: an entry in `boards` in `config/targets.json` (`image`, `"publish": true`), then `python3 scripts/targets.py presets`, and a matching `docs/firmware/<name>.json` ESP Web Tools manifest whose `parts[0].path` is `airplay2-receiver-<name>.bin`. Set `"core": true` only if the board exercises something no other core board does. The docs workflow drops any manifest whose binary is missing from the release.
5. An install card (stable + beta buttons) in `docs/getting-started/flashing.md`.
