#!/usr/bin/env python3
"""Run the MediaRemote relay's stream map against mock event channels.

Compiles main/rtsp/rtsp_relay.c with the real plist parser and builder, and
stand-ins for the event channel (rtsp_events.c) and ESP-IDF: controllers'
streams must each get a stream of ours on the source, opened once with
remoteConrolSessionCreate; the source's replies must reach the controller
that asked, on its event socket; messages sent before the source accepts the
session must be held and follow it; forgetting a controller or losing the source
must free its streams.

Requires Python 3 and a C compiler; no ESP-IDF installation or hardware needed.
Run from any directory with: python3 tests/rtsp_relay/run.py
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

# Only ESP-IDF/platform headers are replaced; the relay and the plist code
# are compiled straight from the repo.
SHIMS = (
    "esp_err.h", "esp_log.h", "esp_heap_caps.h", "esp_random.h",
    "esp_timer.h",
    "freertos/FreeRTOS.h", "freertos/semphr.h",
)

with tempfile.TemporaryDirectory(prefix="rtsp-relay-tests-") as temporary:
    build = Path(temporary)
    for name in SHIMS:
        shim = build / name
        shim.parent.mkdir(parents=True, exist_ok=True)
        shim.write_text('#include "mocks.h"\n')
    # The SETUP builder in bplist_builder.c calls this stream-mode classifier.
    (build / "audio_stream.h").write_text(
        "#include <stdbool.h>\n"
        "typedef int audio_stream_type_t;\n"
        "static inline bool audio_stream_uses_buffer(audio_stream_type_t type) {\n"
        "  return type == 103;\n"
        "}\n"
    )

    command = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        "-I", str(build), "-I", str(HERE), "-I", str(ROOT / "main/rtsp"),
        "-I", str(ROOT / "main/plist"), "-I", str(ROOT / "main/hap"),
        str(HERE / "test.c"), str(ROOT / "main/rtsp/rtsp_relay.c"),
        str(ROOT / "main/plist/bplist_parser.c"),
        str(ROOT / "main/plist/bplist_builder.c"),
        "-o", str(build / "test"),
    ]
    print("MediaRemote relay stream map tests", flush=True)
    subprocess.run(command, check=True)
    result = subprocess.run([str(build / "test")], check=True,
                            stdout=subprocess.PIPE, text=True)
    print("\n".join(line for line in result.stdout.splitlines()
                    if line.startswith("PASS")))
