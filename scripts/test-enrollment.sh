#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
pg_bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
scratch=$(mktemp -d /tmp/dc-enrollment-pg.XXXXXXXX)
cleanup() {
    "$pg_bin/pg_ctl" -D "$scratch/data" -m fast -w stop >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT
mkdir -m 700 "$scratch/socket"
"$pg_bin/initdb" -D "$scratch/data" --username=dc_enrollment_test_admin     --auth-local=trust --auth-host=scram-sha-256 --no-locale > "$scratch/init.log"
printf 'CREATE ROLE dc_ingress NOLOGIN; CREATE ROLE dc_enrollment LOGIN NOBYPASSRLS;\n' |
    "$pg_bin/postgres" --single -D "$scratch/data" postgres > "$scratch/provision.log" 2>&1
"$pg_bin/pg_ctl" -D "$scratch/data" -l "$scratch/postgres.log"     -o "-c listen_addresses= -c unix_socket_directories=$scratch/socket -p 55439" -w start
export DC_ENROLLMENT_TEST_ADMIN="Host=$scratch/socket;Port=55439;Database=postgres;Username=dc_enrollment_test_admin"
export DC_ENROLLMENT_TEST_RUNTIME="Host=$scratch/socket;Port=55439;Database=postgres;Username=dc_enrollment"
"$dotnet_bin" tests/Enrollment.Smoke/bin/Release/net10.0/DeviceConnect.Enrollment.Smoke.dll --synthetic
