#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
export DOTNET_HOST_PATH="$dotnet_bin"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
selection=${1:-all}
case "$selection" in
    all|catalog|rollout|scoped-enrollment) ;;
    *) printf 'Usage: %s [all|catalog|rollout|scoped-enrollment]\n' "$0" >&2; exit 2 ;;
esac
results=${DC_BUILD03_RESULTS:-"$PWD/artifacts/build-03"}
mkdir -p "$results"
results=$(cd "$results" && pwd)
failed=0

run() {
    local label=$1
    shift
    if [[ "$selection" != all && "$selection" != "$label" ]]; then
        return
    fi
    printf '\nBuild 03 / %s\n' "$label"
    if ! "$@"; then
        printf 'FAILED %s\n' "$label" >&2
        failed=1
    fi
}
catalog() {
    "$dotnet_bin" build tests/Catalog.Smoke -c Release -p:RestoreLockedMode=true && ./tests/Catalog.Smoke/run.sh
}
rollout() {
    "$dotnet_bin" test tests/Rollout.Tests -c Release -p:RestoreLockedMode=true \
        --results-directory "$results" --logger 'trx;LogFileName=profile-rollout.trx'
}
enrollment() {
    "$dotnet_bin" build tests/Enrollment.Smoke -c Release -p:RestoreLockedMode=true && ./scripts/test-enrollment.sh
}
run catalog catalog
run rollout rollout
run scoped-enrollment enrollment
exit "$failed"
