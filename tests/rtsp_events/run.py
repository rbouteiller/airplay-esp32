#!/usr/bin/env python3
"""Run the event channel (main/rtsp/rtsp_events.c) against a scripted sender.

The channel's socket is a socketpair and the cipher a stand-in that still
checks key, nonce and length, so a block read out of step fails as it would on
the board. An answer that comes late or in pieces must not end the channel;
one that makes no sense must.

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

SHIMS = (
    "esp_err.h", "esp_log.h", "esp_heap_caps.h", "esp_random.h",
    "esp_timer.h", "sodium.h", "rtsp_handlers.h",
)

with tempfile.TemporaryDirectory(prefix="rtsp-events-tests-") as temporary:
    build = Path(temporary)
    for name in SHIMS:
        (build / name).write_text('#include "mocks.h"\n')
    source = os.environ.get("RTSP_EVENTS_C", ROOT / "main/rtsp/rtsp_events.c")
    # Copied, so its #include "rtsp_handlers.h" finds the stand-in.
    (build / "rtsp_events.c").write_text(Path(source).read_text())
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-D_GNU_SOURCE", "-Wall", "-Wextra", "-Werror", "-g",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-include", str(HERE / "mocks.h"),
        "-I", str(build), "-I", str(HERE), "-I", str(ROOT / "main/rtsp"),
        "-I", str(ROOT / "main/plist"), "-I", str(ROOT / "main/hap"),
        str(HERE / "test.c"), str(build / "rtsp_events.c"),
        "-o", str(build / "test"), "-lpthread",
    ]
    print("AirPlay event channel tests", flush=True)
    subprocess.run(command, check=True)
    result = subprocess.run([str(build / "test")], check=True, timeout=60,
                            stdout=subprocess.PIPE, text=True)
    print("\n".join(line for line in result.stdout.splitlines()
                    if line.startswith("PASS")))
