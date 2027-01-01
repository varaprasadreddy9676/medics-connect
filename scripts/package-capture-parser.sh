#!/usr/bin/env bash
set -euo pipefail
umask 077
export DOTNET_NOLOGO=1 DOTNET_CLI_TELEMETRY_OPTOUT=1
cd "$(dirname "$0")/.."
[[ -f .dev/.bootstrap-complete ]] || { printf '%s\n' 'Run ./scripts/bootstrap-dev.sh first.' >&2; exit 1; }
if [[ -f .dev/capture-parser/approval.json ]]; then
    printf '%s\n' 'The signed V2 capture parser is already packaged for this synthetic environment.'
    exit 0
fi
: "${DC_CAPTURE_PLUGIN_TEST_TRX:?Supply the V2 capture parser TRX from the Build 02 phase batch.}"
[[ -f "$DC_CAPTURE_PLUGIN_TEST_TRX" ]]
command -v docker >/dev/null && docker buildx version >/dev/null || {
    printf '%s\n' 'Docker Buildx is required to independently publish the Linux capture parser.' >&2
    exit 1
}
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
case "$(docker info --format '{{.Architecture}}')" in
    arm64|aarch64) rid=linux-arm64 ;;
    amd64|x86_64) rid=linux-x64 ;;
    *) printf '%s\n' 'Unsupported reference parser Docker architecture.' >&2; exit 1 ;;
esac
scratch=$(mktemp -d .dev/.capture-package.XXXXXX)
trap 'rm -rf "$scratch"' EXIT
mkdir "$scratch/evidence"

docker buildx build --target capture-parser-export --output "type=local,dest=$scratch/publish" \
    --build-arg CAPTURE_PARSER_PACKAGE_VERSION=2.0.0 -f ops/Dockerfile .
"$dotnet_bin" package list --project src/DeviceConnect.Plugin.CaptureParser/DeviceConnect.Plugin.CaptureParser.csproj \
    --include-transitive --vulnerable --format json > "$scratch/evidence/scan.json"
python3 -B ops/package-profile.py capture-evidence "$scratch/publish" "$DC_CAPTURE_PLUGIN_TEST_TRX" "$scratch/evidence" "$rid"
"$dotnet_bin" build src/DeviceConnect.Plugin.Runner -c Release -p:RestoreLockedMode=true
runner=src/DeviceConnect.Plugin.Runner/bin/Release/net10.0/DeviceConnect.Plugin.Runner.dll
manifest=$("$dotnet_bin" "$runner" pack-capture "$scratch/publish" "$scratch/evidence" 2.0.0 "$rid" \
    synthetic-dev-publisher reference-synthetic .dev/pki/publisher.pem .dev/pki/publisher.key "$scratch/reference.dcplugin")
python3 -B ops/capture-parser/prepare.py "$scratch/reference.dcplugin" "$manifest"
