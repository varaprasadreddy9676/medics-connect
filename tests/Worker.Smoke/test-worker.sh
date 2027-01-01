#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
pg_bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
scratch=$(mktemp -d "/tmp/dc-wpg.XXXXXX")
cleanup() {
    "$pg_bin/pg_ctl" -D "$scratch/data" -m fast -w stop >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT
mkdir -m 700 "$scratch/socket"
"$pg_bin/initdb" -D "$scratch/data" --username=dc_test_admin \
    --auth-local=trust --auth-host=scram-sha-256 --no-locale > "$scratch/init.log"
"$pg_bin/pg_ctl" -D "$scratch/data" -l "$scratch/postgres.log" \
    -o "-c listen_addresses= -c unix_socket_directories=$scratch/socket -p 55434" -w start
export DC_TEST_PG_ADMIN="Host=$scratch/socket;Port=55434;Database=postgres;Username=dc_test_admin"
export DOTNET_HOST_PATH="$dotnet_bin"
parser_dll=src/DeviceConnect.Plugin.SampleParser/bin/Release/net10.0/DeviceConnect.Plugin.SampleParser.dll
if [[ -n ${DC_ROLLOUT_V100:-} ]]; then
    parser_dll="$DC_ROLLOUT_V100/DeviceConnect.Plugin.SampleParser.dll"
fi
"$dotnet_bin" tests/Worker.Smoke/bin/Release/net10.0/DeviceConnect.WorkerSmoke.dll \
    "$parser_dll" \
    src/DeviceConnect.Cloud.Worker/bin/Release/net10.0/DeviceConnect.Cloud.Worker.dll
