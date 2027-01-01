#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
postgres_bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
dotnet_bin=${DOTNET_HOST_PATH:-dotnet}
scratch=$(mktemp -d /tmp/dc-artifact-pg.XXXXXX)
socket="$scratch/s"
data="$scratch/db"
mkdir -m 700 "$socket"

cleanup() {
    "$postgres_bin/pg_ctl" -D "$data" -m fast -w stop >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT
"$postgres_bin/initdb" -D "$data" --username=dc_test_admin \
    --auth-local=trust --auth-host=scram-sha-256 --no-locale > "$scratch/init.log"
cat <<'SQL' | "$postgres_bin/postgres" --single -D "$data" postgres > "$scratch/provision.log" 2>&1
CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_dispatcher NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_artifact_worker NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_artifact_test_ingress LOGIN IN ROLE dc_ingress;
CREATE ROLE dc_artifact_test_control LOGIN IN ROLE dc_control;
CREATE ROLE dc_artifact_test_worker LOGIN IN ROLE dc_artifact_worker;
SQL
if grep -E '(^|[[:space:]])(ERROR|FATAL|PANIC):' "$scratch/provision.log"; then
    exit 1
fi
"$postgres_bin/pg_ctl" -D "$data" -l "$scratch/postgres.log" \
    -o "-c listen_addresses= -c unix_socket_directories=$socket -p 55438" -w start

export DC_ARTIFACT_TEST_ADMIN="Host=$socket;Port=55438;Database=postgres;Username=dc_test_admin"
export DC_ARTIFACT_TEST_INGRESS="Host=$socket;Port=55438;Database=postgres;Username=dc_artifact_test_ingress"
export DC_ARTIFACT_TEST_WORKER="Host=$socket;Port=55438;Database=postgres;Username=dc_artifact_test_worker"
export DC_ARTIFACT_TEST_CONTROL="Host=$socket;Port=55438;Database=postgres;Username=dc_artifact_test_control"
case "${1:-}" in
    "") phase=--apply-migrations ;;
    --postgres-only) phase=--postgres-only ;;
    *) printf 'Usage: %s [--postgres-only]\n' "$0" >&2; exit 2 ;;
esac
"$dotnet_bin" tests/Artifact.Smoke/bin/Release/net10.0/Artifact.Smoke.dll --synthetic "$phase"
