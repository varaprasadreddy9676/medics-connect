#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
pg_bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
scratch=$(mktemp -d "${TMPDIR:-/tmp}/dc-pg.XXXXXX")
cleanup() {
    "$pg_bin/pg_ctl" -D "$scratch/data" -m fast -w stop >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT
mkdir -m 700 "$scratch/socket"
"$pg_bin/initdb" -D "$scratch/data" --username=dc_test_admin \
    --auth-local=trust --auth-host=scram-sha-256 --no-locale > "$scratch/init.log"
printf 'CREATE ROLE dc_test_runtime LOGIN;\n' |
    "$pg_bin/postgres" --single -D "$scratch/data" postgres > "$scratch/provision.log" 2>&1
"$pg_bin/pg_ctl" -D "$scratch/data" -l "$scratch/postgres.log" \
    -o "-c listen_addresses= -c unix_socket_directories=$scratch/socket -p 55433" -w start
export DC_TEST_PG_ADMIN="Host=$scratch/socket;Port=55433;Database=postgres;Username=dc_test_admin"
export DC_TEST_PG_INGRESS="Host=$scratch/socket;Port=55433;Database=postgres;Username=dc_test_runtime"
export DOTNET_HOST_PATH="$dotnet_bin"
"$dotnet_bin" tests/IngressSmoke/bin/Release/net10.0/DeviceConnect.IngressSmoke.dll \
    src/DeviceConnect.Cloud.Api/bin/Release/net10.0/DeviceConnect.Cloud.Api.dll
