#!/usr/bin/env python3
"""Fuzz the binary plist parser under AddressSanitizer and UBSan.

Requires Python 3 and a C compiler. Run with: python3 tests/bplist_fuzz/run.py
"""

import os
from pathlib import Path
import plistlib
import shlex
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

SEED = {
    "type": 103,
    "name": "Room",
    "rate": 1.0,
    "params": {"name": "Café", "type": True},
    "streams": [{"type": 103, "shk": bytes(32), "ekey": bytes(16),
                 "eiv": bytes(16), "ct": 4}],
}

with tempfile.TemporaryDirectory(prefix="bplist-fuzz-") as temporary:
    build = Path(temporary)
    (build / "seed.plist").write_bytes(
        plistlib.dumps(SEED, fmt=plistlib.FMT_BINARY))
    (build / "compat.h").write_text(
        "#include <stddef.h>\n#include <string.h>\n"
        "static inline size_t test_strlcpy(char *d, const char *s, size_t n) {\n"
        "  size_t l = strlen(s);\n"
        "  if (n) { size_t c = l < n - 1 ? l : n - 1;\n"
        "           memcpy(d, s, c); d[c] = 0; }\n"
        "  return l;\n}\n"
        "#define strlcpy test_strlcpy\n")
    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-g", "-O1", "-fsanitize=address,undefined",
        "-fno-sanitize-recover=all", "-include", str(build / "compat.h"),
        "-I", str(ROOT / "main/plist"), str(HERE / "test.c"),
        str(ROOT / "main/plist/bplist_parser.c"), "-o", str(build / "test"),
    ]
    subprocess.run(command, check=True)
    subprocess.run([str(build / "test"), str(build / "seed.plist")],
                   check=True, timeout=600)
