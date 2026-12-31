#!/usr/bin/env python3
"""Run the real playback_control.c on the host: the DAC level and the software
gain, which must agree, for every source, level and mute, alone and in a group.

Requires Python 3 and a C compiler; no ESP-IDF installation or hardware needed.
Run from any directory with: python3 tests/playback_volume/run.py
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

SHIMS = ("esp_err.h", "esp_log.h", "rtsp_events.h", "usb_hid_control.h",
         "freertos/FreeRTOS.h", "freertos/semphr.h")

with tempfile.TemporaryDirectory(prefix="playback-volume-tests-") as temporary:
    build = Path(temporary)
    (build / "freertos").mkdir()
    for name in SHIMS:
        (build / name).write_text('#include "mocks.h"\n')
    print("Playback volume host tests", flush=True)
    binary = build / "test"
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-DCONFIG_BT_A2DP_ENABLE", "-DCONFIG_USB_AUDIO_SINK",
        "-I", str(build), "-I", str(HERE),
        "-I", str(ROOT / "components/dac/include"),
        "-I", str(ROOT / "main"), "-I", str(ROOT / "main/network"),
        "-I", str(ROOT / "main/audio"),
        "-I", str(ROOT / "main/rtsp"),
        str(ROOT / "main/playback_control.c"),
        str(HERE / "test.c"), "-o", str(binary), "-lm",
    ]
    subprocess.run(command, check=True)
    subprocess.run([str(binary)], check=True)
