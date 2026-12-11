#!/usr/bin/env python3
"""Check the TAS57xx HybridFlow biquad designer against PurePath captures,
and the HF4 EQ map against the shipped bases.

Requires Python 3 and a C compiler; no ESP-IDF installation or hardware needed.
Run from any directory with: python3 tests/tas57xx_bq/run.py
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

with tempfile.TemporaryDirectory(prefix="tas57xx-bq-tests-") as temporary:
    build = Path(temporary)
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(HERE / "stubs"),
        "-I", str(ROOT / "components/dac_tas57xx"),
        str(HERE / "test.c"),
        str(ROOT / "components/dac_tas57xx/tas57xx_cram.c"),
        str(ROOT / "components/dac_tas57xx/tas57xx_hf4.c"),
        f'-DHF4_BASE_DIR="{ROOT / "data/hf"}"',
        "-lm", "-o", str(build / "test"),
    ]
    print("TAS57xx biquad host tests", flush=True)
    subprocess.run(command, check=True)
    subprocess.run([str(build / "test")], check=True)
