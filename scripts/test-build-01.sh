#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
export DOTNET_HOST_PATH="$dotnet_bin"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_GENERATE_ASPNET_CERTIFICATE=false
scratch=$(mktemp -d /tmp/dc-build01.XXXXXX)
trap 'rm -rf "$scratch"' EXIT

"$dotnet_bin" restore DeviceConnect.sln --locked-mode
"$dotnet_bin" build DeviceConnect.sln -c Release --no-restore
export DC_ROLLOUT_V100="$scratch/parser-1.0.0"
export DC_ROLLOUT_V101="$scratch/parser-1.0.1"
parser=src/DeviceConnect.Plugin.SampleParser
"$dotnet_bin" publish "$parser" -c Release --no-restore -p:ParserPackageVersion=1.0.0 -o "$DC_ROLLOUT_V100"
"$dotnet_bin" publish "$parser" -c Release --no-restore -p:ParserPackageVersion=1.0.1 -o "$DC_ROLLOUT_V101"

failed=0
check() {
    if ! "$@"; then
        printf 'Phase check failed: %s\n' "$1" >&2
        failed=1
    fi
}

for project in tests/Edge.Tests tests/Plugin.Tests; do
    check "$dotnet_bin" test "$project" -c Release --no-build --no-restore
done
check "$dotnet_bin" test tests/Delivery.Tests -c Release --no-build --no-restore     --filter 'FullyQualifiedName!~AudienceWebhookV2Tests'
check "$dotnet_bin" run --project tests/ContractSmoke -c Release --no-build --no-restore
check ./scripts/test-ingress.sh
check ./tests/Worker.Smoke/test-worker.sh
check ./tests/ControlSmoke/test-control.sh
check ./tests/Delivery.Smoke/run.sh
exit "$failed"
