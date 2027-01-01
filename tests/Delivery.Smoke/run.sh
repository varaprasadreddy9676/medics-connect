#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
postgres_bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
scratch=$(mktemp -d /tmp/dc-delivery-pg.XXXXXX)
socket_path="$scratch/s"
data_path="$scratch/db"
mkdir -m 700 "$socket_path"

cleanup() {
    "$postgres_bin/pg_ctl" -D "$data_path" -m fast -w stop >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT

"$postgres_bin/initdb" -D "$data_path" --username=dc_test_admin \
    --auth-local=trust --auth-host=scram-sha-256 --no-locale > "$scratch/init.log"
cat <<'SQL' | "$postgres_bin/postgres" --single -D "$data_path" postgres > "$scratch/provision.log" 2>&1
CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_dispatcher NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_control_login LOGIN IN ROLE dc_control;
CREATE ROLE dc_dispatcher_login LOGIN IN ROLE dc_dispatcher;
SQL
if grep -E '(^|[[:space:]])(ERROR|FATAL|PANIC):' "$scratch/provision.log"; then
    exit 1
fi
"$postgres_bin/pg_ctl" -D "$data_path" -l "$scratch/postgres.log" \
    -o "-c listen_addresses= -c unix_socket_directories=$socket_path -p 55437" -w start

export DC_TEST_PG_ADMIN="Host=$socket_path;Port=55437;Database=postgres;Username=dc_test_admin"
export DC_TEST_PG_DISPATCH="Host=$socket_path;Port=55437;Database=postgres;Username=dc_dispatcher_login"
export DC_TEST_PG_CONTROL="Host=$socket_path;Port=55437;Database=postgres;Username=dc_control_login"
"$dotnet_bin" tests/Delivery.Smoke/bin/Release/net10.0/Delivery.Smoke.dll --synthetic --apply-migrations
