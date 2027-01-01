#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
export DOTNET_HOST_PATH="$dotnet_bin"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
selection=${1:-all}
case "$selection" in
    all|preview|twin|registry) ;;
    *) printf 'Usage: %s [all|preview|twin|registry]\n' "$0" >&2; exit 2 ;;
esac
results=${DC_BUILD05_RESULTS:-"$PWD/artifacts/build-05"}
mkdir -p "$results"
results=$(cd "$results" && pwd)
failed=0

run() {
    local label=$1
    shift
    if [[ "$selection" != all && "$selection" != "$label" ]]; then
        return
    fi
    printf '\nBuild 05 / %s\n' "$label"
    if ! "$@"; then
        printf 'FAILED %s\n' "$label" >&2
        failed=1
    fi
}

unit() {
    "$dotnet_bin" test "$1" -c Release -p:RestoreLockedMode=true \
        --results-directory "$results" --logger "trx;LogFileName=$2.trx"
}

registry() {
    "$dotnet_bin" build tests/Studio.Registry.Smoke -c Release -p:RestoreLockedMode=true &&
        ./tests/Studio.Registry.Smoke/test-studio-registry.sh
}

run preview unit tests/Studio.Tests studio-preview
run twin unit tests/Studio.Twin.Tests studio-twin
run registry registry
exit "$failed"
