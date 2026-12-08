#!/bin/bash
# SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build one image from config/targets.json and stamp its boards: used by
# .github/workflows/build.yml, and runnable locally with ESP-IDF exported.
#
#   ci_build_image.sh IMAGE TARGET BETA PUBLISH [NAME:BOARD ...]
#
# IMAGE is its configure preset, TARGET its chip, BETA ON or OFF. PUBLISH is
# the image's own name if its generic build is published, or "-". Each
# NAME:BOARD reconfigures the same build with -DAIRPLAY_BOARD=BOARD, which
# only regenerates the board presets and relinks, and publishes it as NAME.
# Binaries land in out/: airplay2-receiver-NAME.bin (merged, for the web
# installer) and ota-firmware-NAME.bin (the app image, for OTA).
set -euo pipefail

image=$1 target=$2 beta=$3 publish=$4
shift 4
build="build/$image"
mkdir -p out

save() {
  local name=$1
  (cd "$build" &&
    esptool --chip "$target" merge-bin --format raw -o merged-firmware.bin \
      $(cat flash_args))
  cp "$build/merged-firmware.bin" "out/airplay2-receiver-$name.bin"
  cp "$build/airplay2-receiver.bin" "out/ota-firmware-$name.bin"
  echo "== $name: $(stat -c %s "out/ota-firmware-$name.bin" 2>/dev/null ||
    stat -f %z "out/ota-firmware-$name.bin") bytes"
}

echo "== Compiling image $image ($target)"
idf.py --preset "$image" -DFIRMWARE_BETA="$beta" -DAIRPLAY_BOARD= build
if [ "$publish" != "-" ]; then
  save "$publish"
fi

for pair in "$@"; do
  name=${pair%%:*}
  board=${pair#*:}
  echo "== Stamping $name (board $board) from $image"
  idf.py --preset "$image" -DFIRMWARE_BETA="$beta" -DAIRPLAY_BOARD="$board" \
    build
  save "$name"
done
