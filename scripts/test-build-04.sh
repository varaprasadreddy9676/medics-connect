#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
export DOTNET_HOST_PATH="$dotnet_bin"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
selection=${1:-all}
case "$selection" in
    all|signatures|exports|relay-inbox|relay-runner|relay-application) ;;
    *) printf 'Usage: %s [all|signatures|exports|relay-inbox|relay-runner|relay-application]\n' "$0" >&2; exit 2 ;;
esac
results=${DC_BUILD04_RESULTS:-"$PWD/artifacts/build-04"}
mkdir -p "$results"
results=$(cd "$results" && pwd)
failed=0

run() {
    local label=$1
    shift
    if [[ "$selection" != all && "$selection" != "$label" ]]; then
        return
    fi
    printf '\nBuild 04 / %s\n' "$label"
    if ! "$@"; then
        printf 'FAILED %s\n' "$label" >&2
        failed=1
    fi
}

unit() {
    local project=$1
    local report=$2
    shift 2
    "$dotnet_bin" test "$project" -c Release -p:RestoreLockedMode=true \
        --results-directory "$results" --logger "trx;LogFileName=$report.trx" "$@"
}

relay_application() {
    "$dotnet_bin" build tests/RelayApplication.Smoke -c Release -p:RestoreLockedMode=true &&
        ./tests/RelayApplication.Smoke/test-relay-application.sh
}

run signatures unit tests/Delivery.Tests relay-signatures --filter FullyQualifiedName~AudienceWebhookV2Tests
run exports unit tests/Interop.Tests reference-exports
run relay-inbox unit tests/Relay.Tests relay-inbox
run relay-runner unit tests/Relay.Runner.Tests relay-runner
run relay-application relay_application
exit "$failed"
