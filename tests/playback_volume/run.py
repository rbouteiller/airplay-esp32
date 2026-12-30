#!/usr/bin/env python3
"""Run the real playback_control.c on the host: the software gain a DAC with
no volume control depends on, for each network source, level and mute.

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

SHIMS = ("esp_err.h", "esp_log.h", "rtsp_events.h")

with tempfile.TemporaryDirectory(prefix="playback-volume-tests-") as temporary:
    build = Path(temporary)
    for name in SHIMS:
        (build / name).write_text('#include "mocks.h"\n')
    print("Playback volume host tests", flush=True)
    binary = build / "test"
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(build), "-I", str(HERE),
        "-I", str(ROOT / "components/dac/include"),
        "-I", str(ROOT / "main"), "-I", str(ROOT / "main/network"),
        "-I", str(ROOT / "main/rtsp"),
        str(ROOT / "main/playback_control.c"),
        str(HERE / "test.c"), "-o", str(binary),
    ]
    subprocess.run(command, check=True)
    subprocess.run([str(binary)], check=True)
