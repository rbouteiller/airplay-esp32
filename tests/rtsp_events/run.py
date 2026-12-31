#!/usr/bin/env python3
"""Run the real rtsp_events.c on the host: telling the sender a volume must
never wait for the network, and only the newest level may go out.

Requires Python 3 and a C compiler; no ESP-IDF installation or hardware needed.
Run from any directory with: python3 tests/rtsp_events/run.py
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

SHIMS = ("esp_heap_caps.h", "esp_log.h", "esp_random.h", "sodium.h", "hap.h",
         "plist.h", "rtsp_handlers.h", "freertos/FreeRTOS.h",
         "freertos/task.h")

with tempfile.TemporaryDirectory(prefix="rtsp-events-tests-") as temporary:
    build = Path(temporary)
    (build / "freertos").mkdir()
    for name in SHIMS:
        (build / name).write_text('#include "mocks.h"\n')
    # A quoted include looks beside the source first, so test a copy
    for name in ("rtsp_events.c", "rtsp_events.h"):
        (build / name).write_text((ROOT / "main/rtsp" / name).read_text())
    print("AirPlay event channel host tests", flush=True)
    binary = build / "test"
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(build), "-I", str(HERE),
        str(build / "rtsp_events.c"), str(HERE / "test.c"),
        "-o", str(binary),
    ]
    subprocess.run(command, check=True)
    subprocess.run([str(binary)], check=True)
