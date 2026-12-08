"""Point PlatformIO's filesystem targets at the same staged image CMake uses.

PlatformIO packs $PROJECT_DATA_DIR with its own mkspiffs rather than using the
storage.bin that spiffs_create_partition_image() produces, so without this the
two flows disagree: `idf.py flash` would write gzipped pages and
`pio run -t uploadfs` would write raw ones, which do not fit a 4 MB board.
"""

import os
import re
import subprocess
import sys

Import("env")  # noqa: F821 - injected by PlatformIO

FS_TARGETS = {"buildfs", "uploadfs", "uploadfsota"}

# Both DAC drivers keep their DSP images in hf/, so each build carries only the
# family it can actually load. Every driver is on unless switched off, so a
# family's files are dropped only when its driver is explicitly disabled.
DRIVER_ASSETS = {
    "CONFIG_DAC_TAS57XX": ("hf/base-hf*.bin", "hf/tas57xx_fw*.bin"),
    "CONFIG_DAC_TAS58XX": ("hf/tas5825m_fw*.bin",),
}


def read(path):
    if not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return f.read()


def sdkconfig_text(project_dir):
    """The config this env builds with: its generated sdkconfig if one exists,
    otherwise its sdkconfig.defaults layers concatenated. A pre: script can run
    before CMake has configured, so the generated file may not exist yet."""
    generated = read(os.path.join(project_dir,
                                  "sdkconfig." + env.subst("$PIOENV")))
    if generated is not None:
        return generated
    args = env.GetProjectOption("board_build.cmake_extra_args", "")
    if not isinstance(args, str):
        args = " ".join(args)
    layers = re.search(r"-DSDKCONFIG_DEFAULTS=([^\"\s]+)", args)
    if not layers:
        return ""
    text = ""
    for layer in layers.group(1).split(";"):
        # IDF loads <layer>.<target> straight after each layer.
        for path in (layer, layer + "." + env.BoardConfig().get(
                "build.mcu", "")):
            text += read(os.path.join(project_dir, path)) or ""
    return text


def disabled(config, symbol):
    return re.search(r"^(# %s is not set|%s=n)$" % (symbol, symbol), config,
                     re.MULTILINE) is not None


if FS_TARGETS & set(COMMAND_LINE_TARGETS):  # noqa: F821 - SCons global
    project_dir = env.subst("$PROJECT_DIR")
    staged = os.path.join(env.subst("$BUILD_DIR"), "spiffs_image")
    cmd = [sys.executable,
           os.path.join(project_dir, "scripts", "gen_spiffs_image.py")]
    config = sdkconfig_text(project_dir)
    for symbol, patterns in DRIVER_ASSETS.items():
        if disabled(config, symbol):
            for pattern in patterns:
                cmd += ["--exclude", pattern]
    cmd += [env.subst("$PROJECT_DATA_DIR"), staged]
    subprocess.check_call(cmd)
    env.Replace(PROJECT_DATA_DIR=staged)
