#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
: "${COMPOSE_PROJECT_NAME:?Set COMPOSE_PROJECT_NAME to your fresh disposable capture stack}"
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
export DOTNET_HOST_PATH="$dotnet_bin"
"$dotnet_bin" build tests/CaptureReference.Smoke/DeviceConnect.CaptureReferenceSmoke.csproj -c Release -p:RestoreLockedMode=true
"$dotnet_bin" build src/DeviceConnect.Simulator/DeviceConnect.Simulator.csproj -c Release -p:RestoreLockedMode=true
python3 tests/CaptureReference.Smoke/authorize.py "$dotnet_bin" \
    tests/CaptureReference.Smoke/bin/Release/net10.0/DeviceConnect.CaptureReferenceSmoke.dll \
    src/DeviceConnect.Simulator/bin/Release/net10.0/DeviceConnect.Simulator.dll
