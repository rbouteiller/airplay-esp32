#!/usr/bin/env python3
"""Run the board config parser on the host, and check every preset.

Compiles components/board_config/board_config_json.c with cJSON, then runs
the unit tests and parses, validates and round-trips each config/boards/*.json
against the pins its chip has. Then compiles board_config.c against an
in-memory NVS (store_test.c, stubs/) and checks what each boot settles on.

cJSON comes from managed_components/ after a firmware build; failing that it
is fetched at the version main/idf_component.yml pins.
Run from any directory with: python3 tests/board_config/run.py
"""

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import urllib.request


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANAGED = ROOT / "managed_components/espressif__cjson/cJSON"


def cjson_dir(scratch):
    if (MANAGED / "cJSON.c").exists():
        return MANAGED
    manifest = (ROOT / "main/idf_component.yml").read_text()
    version = re.search(r'espressif/cjson:\s*"\^?([\d.]+)', manifest).group(1)
    dest = scratch / "cjson"
    dest.mkdir()
    base = f"https://raw.githubusercontent.com/DaveGamble/cJSON/v{version}/"
    for name in ("cJSON.c", "cJSON.h"):
        with urllib.request.urlopen(base + name, timeout=30) as r:
            (dest / name).write_bytes(r.read())
    return dest


with tempfile.TemporaryDirectory(prefix="board-config-tests-") as temporary:
    build = Path(temporary)
    cjson = cjson_dir(build)
    binary = build / "test"
    cc = shlex.split(os.environ.get("CC", "cc"))
    sanitize = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    print("Board config host tests", flush=True)
    # cJSON is third-party: our warning flags are not its to meet.
    subprocess.run(cc + ["-std=gnu11", "-w", "-g", "-O1"] + sanitize + [
        "-c", str(cjson / "cJSON.c"), "-o", str(build / "cJSON.o")],
        check=True)
    subprocess.run(cc + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1"] + sanitize + [
        "-I", str(ROOT / "components/board_config/include"),
        "-I", str(cjson),
        str(HERE / "test.c"),
        str(ROOT / "components/board_config/board_config_json.c"),
        str(build / "cJSON.o"),
        "-o", str(binary),
    ], check=True)
    args = []
    for path in sorted((ROOT / "config/boards").glob("*.json")):
        chip = json.loads(path.read_text()).get("chip", "")
        args += [chip, str(path)]
    subprocess.run([str(binary)] + args, check=True)

    # The stored choice and boot logic in board_config.c, against an
    # in-memory NVS and stand-ins for the few ESP-IDF headers it includes.
    store = build / "store_test"
    print("Board config store host tests", flush=True)
    subprocess.run(cc + [
        "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-g", "-O1"] + sanitize + [
        "-I", str(HERE / "stubs"),
        "-I", str(ROOT / "components/board_config/include"),
        "-I", str(cjson),
        str(HERE / "store_test.c"),
        str(ROOT / "components/board_config/board_config.c"),
        str(ROOT / "components/board_config/board_config_json.c"),
        str(build / "cJSON.o"),
        "-o", str(store),
    ], check=True)
    subprocess.run([str(store)], check=True)
