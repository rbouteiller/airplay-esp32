#!/usr/bin/env bash
# Build airplay2-receiver for the ESP32-C5-WROOM-1-N16R8.
#
#   . $IDF_PATH/export.sh          # ESP-IDF 6.1
#   scripts/build-c5.sh            # first time: scripts/build-c5.sh --set-target
#
# SDKCONFIG_DEFAULTS points idf.py at the tracked board defaults (16 MB flash,
# 8 MB quad PSRAM, 5 GHz preferred) instead of the ESP-IDF defaults.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

: "${IDF_PATH:?source an ESP-IDF 6.1 export.sh first}"

export SDKCONFIG_DEFAULTS="config/sdkconfig.defaults;config/sdkconfig.defaults.c5wroom16"
# Board builds carry a fixed version tag instead of version.txt + "-g<hash>-dirty".
export FIRMWARE_VER_ARG="-DFIRMWARE_VER=0.3.0-Octopus"

for arg in "$@"; do
  case "$arg" in
    --set-target) idf.py set-target esp32c5 ;;
    --clean)      idf.py fullclean ;;
    *)            echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

idf.py $FIRMWARE_VER_ARG build

echo
echo "firmware: build/airplay2-receiver.bin"
echo "flash:    curl -X POST --data-binary @build/airplay2-receiver.bin http://<device-ip>/api/ota/update"
