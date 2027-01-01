#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
if [[ $# != 1 || ${1:-} != --fresh-synthetic ]]; then
    printf '%s\n' 'Usage: ./scripts/test-edge-ingress-outage.sh --fresh-synthetic' \
        'Requires an untouched Build 01 fixture with this checkout’s base Compose ingress and PostgreSQL running.' \
        'This stops and starts that ingress and consumes two sequence numbers at synthetic site a.' >&2
    exit 2
fi
[[ $(uname -s) == Linux ]] || { printf '%s\n' 'This Compose outage drill requires Linux.' >&2; exit 1; }
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
if [[ ${DC_DEMO_SKIP_BUILD:-0} != 1 ]]; then
    "$dotnet_bin" build src/DeviceConnect.Edge.Cli -c Release -p:RestoreLockedMode=true
    "$dotnet_bin" build src/DeviceConnect.Simulator -c Release -p:RestoreLockedMode=true
fi
export DOTNET_HOST_PATH="$dotnet_bin"
exec python3 -B ops/edge-ingress-outage.py
