# Build airplay2-receiver for the ESP32-C5-WROOM-1-N16R8.
#
#   . C:\esp\esp-idf\export.ps1     # or any ESP-IDF 6.1 environment
#   .\scripts\build-c5.ps1          # first time add -SetTarget, add -Clean for fullclean
#
# The board defaults file is what makes this a C5 build: 16 MB flash, 8 MB
# quad PSRAM, 5 GHz preferred.  Set it through SDKCONFIG_DEFAULTS so `idf.py`
# regenerates sdkconfig from the tracked defaults instead of the ones baked
# into the ESP-IDF checkout.
param(
  [switch]$SetTarget,
  [switch]$Clean
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
  if (-not $env:IDF_PATH) {
    throw "IDF_PATH is not set. Source an ESP-IDF 6.1 export script first, e.g. `. C:\esp\esp-idf\export.ps1`"
  }

  $env:SDKCONFIG_DEFAULTS = 'config/sdkconfig.defaults;config/sdkconfig.defaults.c5wroom16'
  # Board builds carry a fixed version tag instead of version.txt + "-g<hash>-dirty".
  $env:FIRMWARE_VER_ARG = '-DFIRMWARE_VER=0.3.0-Octopus'

  if ($SetTarget) {
    idf.py set-target esp32c5
    if ($LASTEXITCODE -ne 0) { throw "set-target failed ($LASTEXITCODE)" }
  }
  if ($Clean) {
    idf.py fullclean
    if ($LASTEXITCODE -ne 0) { throw "fullclean failed ($LASTEXITCODE)" }
  }

  idf.py $env:FIRMWARE_VER_ARG build
  if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }

  Write-Host ''
  Write-Host 'firmware: build/airplay2-receiver.bin'
  Write-Host 'flash:    curl -X POST --data-binary @build/airplay2-receiver.bin http://<device-ip>/api/ota/update'
} finally {
  Pop-Location
}
