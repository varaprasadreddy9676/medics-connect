#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
export DOTNET_HOST_PATH="$dotnet_bin"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
selection=${1:-all}
case "$selection" in
    all|units|capture-parser-unit|artifact-db|recovery|enrollment|capture-worker) ;;
    *) printf 'Usage: %s [all|units|capture-parser-unit|artifact-db|recovery|enrollment|capture-worker]\n' "$0" >&2; exit 2 ;;
esac
results=${DC_BUILD02_RESULTS:-"$PWD/artifacts/build-02"}
mkdir -p "$results"
results=$(cd "$results" && pwd)
failed=0

run() {
    local label=$1
    shift
    printf '\nBuild 02 / %s\n' "$label"
    if ! "$@"; then
        printf 'FAILED %s\n' "$label" >&2
        failed=1
    fi
}

build() {
    "$dotnet_bin" build "$1" -c Release -p:RestoreLockedMode=true
}

unit() {
    local project=$1
    local report=$2
    shift 2
    "$dotnet_bin" test "$project" -c Release -p:RestoreLockedMode=true \
        --results-directory "$results" --logger "trx;LogFileName=$report.trx" "$@"
}

capture_parser_unit() {
    unit tests/CapturePlugin.Tests capture-plugin
}

units() {
    run ownership unit tests/Ownership.Tests ownership
    run edge-ownership unit tests/Edge.Tests edge-ownership --filter         'FullyQualifiedName~ReferenceOwnershipGateTests|FullyQualifiedName~ReadyFileInboxTests'
    run capture unit tests/Capture.Tests capture
    run parser capture_parser_unit
    run artifacts unit tests/Artifact.Tests artifacts
    run policy unit tests/Policy.Tests policy
}

artifact_db() {
    build tests/Artifact.Smoke && ./tests/Artifact.Smoke/run.sh --postgres-only
}

recovery() {
    build src/DeviceConnect.Cloud.RecoveryApi && build tests/Recovery.Smoke && ./tests/Recovery.Smoke/test-recovery.sh
}

enrollment() {
    build tests/Enrollment.Smoke && ./scripts/test-enrollment.sh
}

capture_worker() {
    build src/DeviceConnect.Plugin.CaptureParser && build tests/CaptureWorker.Smoke && \
        ./tests/CaptureWorker.Smoke/test-capture-parser.sh
}

if [[ "$selection" == all || "$selection" == units ]]; then units; fi
if [[ "$selection" == capture-parser-unit ]]; then run parser capture_parser_unit; fi
if [[ "$selection" == all || "$selection" == artifact-db ]]; then run artifact-db artifact_db; fi
if [[ "$selection" == all || "$selection" == recovery ]]; then run recovery recovery; fi
if [[ "$selection" == all || "$selection" == enrollment ]]; then run enrollment enrollment; fi
if [[ "$selection" == all || "$selection" == capture-worker ]]; then run capture-worker capture_worker; fi
exit "$failed"
