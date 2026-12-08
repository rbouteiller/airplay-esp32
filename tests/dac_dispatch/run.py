#!/usr/bin/env python3
"""Run the DAC dispatch layer on the host: output delay and latency sum.

Every plain-DAC preset (dac_hw_t.plain_delay, from the board config) is
tried in one build.
Requires Python 3 and a C compiler; no ESP-IDF installation or hardware needed.
Run from any directory with: python3 tests/dac_dispatch/run.py
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

SHIMS = ("esp_err.h",)

with tempfile.TemporaryDirectory(prefix="dac-dispatch-tests-") as temporary:
    build = Path(temporary)
    for name in SHIMS:
        shim = build / name
        shim.parent.mkdir(parents=True, exist_ok=True)
        shim.write_text('#include "mocks.h"\n')
    print("DAC dispatch host tests", flush=True)
    (build / "sdkconfig.h").write_text("")
    binary = build / "test"
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(build), "-I", str(HERE),
        "-I", str(ROOT / "components/dac/include"),
        "-I", str(ROOT / "main/audio"),
        str(HERE / "test.c"), "-o", str(binary),
    ]
    subprocess.run(command, check=True)
    subprocess.run([str(binary)], check=True)
