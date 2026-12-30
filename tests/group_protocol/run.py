#!/usr/bin/env python3
"""Host tests for the group volume wire format (main/network/group_protocol.c).

Requires Python 3 and a C compiler. Run from any directory with:
python3 tests/group_protocol/run.py
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

with tempfile.TemporaryDirectory(prefix="group-protocol-tests-") as temporary:
    print("Group protocol host tests", flush=True)
    binary = Path(temporary) / "test"
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(ROOT / "main/network"),
        str(ROOT / "main/network/group_protocol.c"),
        str(HERE / "test.c"), "-o", str(binary),
    ]
    subprocess.run(command, check=True)
    subprocess.run([str(binary)], check=True)
