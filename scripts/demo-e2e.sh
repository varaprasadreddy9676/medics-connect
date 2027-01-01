#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ -f .dev/plugin/.packaged ]] || { printf '%s\n' 'Prepare the signed synthetic reference package first.' >&2; exit 1; }
for argument in "$@"; do
    case "$argument" in
        --automated|--receipt-faults|--direct-workspace) ;;
        *) printf '%s\n' 'Usage: ./scripts/demo-e2e.sh [--automated] [--receipt-faults | --direct-workspace]' >&2; exit 2 ;;
    esac
done
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
if [[ ${DC_DEMO_SKIP_BUILD:-0} != 1 ]]; then
    "$dotnet_bin" build src/DeviceConnect.Edge.Cli -c Release -p:RestoreLockedMode=true
    "$dotnet_bin" build src/DeviceConnect.Simulator -c Release -p:RestoreLockedMode=true
fi
export DOTNET_HOST_PATH="$dotnet_bin"
exec python3 ops/demo.py "$@"
