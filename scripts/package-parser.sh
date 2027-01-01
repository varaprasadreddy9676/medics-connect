#!/usr/bin/env bash
set -euo pipefail
umask 077
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
cd "$(dirname "$0")/.."
[[ -f .dev/.bootstrap-complete ]] || { printf '%s\n' 'Run ./scripts/bootstrap-dev.sh first.' >&2; exit 1; }
if [[ -f .dev/plugin/.packaged ]]; then
    printf '%s\n' 'The signed reference package is already staged for this synthetic environment.'
    exit 0
fi
command -v docker >/dev/null && docker buildx version >/dev/null || {
    printf '%s\n' 'Docker Buildx is required to independently publish the Linux parser.' >&2
    exit 1
}
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
command -v "$dotnet_bin" >/dev/null
docker_arch=$(docker info --format '{{.Architecture}}')
case "$docker_arch" in
    arm64|aarch64) rid=linux-arm64 ;;
    amd64|x86_64) rid=linux-x64 ;;
    *) printf '%s\n' 'The Docker engine architecture has no Build 01 reference parser.' >&2; exit 1 ;;
esac
scratch=$(mktemp -d .dev/plugin/.package.XXXXXX)
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/evidence"

# Build separately from every application image using only the parser's project and lock graph.
docker buildx build --target parser-export --output "type=local,dest=$scratch/publish" \
    --build-arg PARSER_PACKAGE_VERSION=1.0.0 -f ops/Dockerfile .
if [[ -z ${DC_PLUGIN_TEST_TRX:-} ]]; then
    "$dotnet_bin" test tests/Plugin.Tests/Plugin.Tests.csproj -c Release --logger 'trx;LogFileName=parser.trx' \
        --results-directory "$scratch/results" -p:RestoreLockedMode=true
    DC_PLUGIN_TEST_TRX=$scratch/results/parser.trx
fi
"$dotnet_bin" package list --project src/DeviceConnect.Plugin.SampleParser/DeviceConnect.Plugin.SampleParser.csproj \
    --include-transitive --vulnerable --format json > "$scratch/evidence/scan.json"
python3 ops/package-profile.py evidence "$scratch/publish" "$DC_PLUGIN_TEST_TRX" "$scratch/evidence" "$rid"
"$dotnet_bin" build src/DeviceConnect.Plugin.Runner -c Release -p:RestoreLockedMode=true
runner=src/DeviceConnect.Plugin.Runner/bin/Release/net10.0/DeviceConnect.Plugin.Runner.dll
manifest=$("$dotnet_bin" "$runner" pack "$scratch/publish" "$scratch/evidence" 1.0.0 "$rid" \
    synthetic-dev-publisher reference-synthetic .dev/pki/publisher.pem .dev/pki/publisher.key "$scratch/reference.dcplugin")
python3 ops/package-profile.py stage "$scratch/reference.dcplugin" "$manifest"
