#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."

if [[ ( $# != 4 && $# != 5 ) || "$1" != "--synthetic" || ! "$2" =~ ^[1-9][0-9]{2,7}$ || ! "$3" =~ ^[1-9][0-9]{2,5}$ ]]; then
    printf 'Usage: %s --synthetic <100..20000000 rows> <100..100000 chunk> <new-report.json> [--restore]\n' "$0" >&2
    exit 2
fi
rows=$2
batch=$3
report=$4
restore=${5:-}
if [[ $# == 5 && "$restore" != --restore ]]; then exit 2; fi
(( rows <= 20000000 && batch <= 100000 )) || exit 2
if [[ -e "$report" || -L "$report" ]]; then
    printf '%s\n' 'The evidence report must be a new file.' >&2
    exit 2
fi

bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
required_tools=(initdb pg_ctl postgres psql)
minimum_kib_per_raw=6
if [[ $restore == --restore ]]; then
    required_tools+=(pg_dump pg_restore)
    minimum_kib_per_raw=15
fi
for tool in "${required_tools[@]}"; do
    [[ -x "$bin/$tool" ]] || { printf 'PostgreSQL 18 binary missing: %s\n' "$tool" >&2; exit 2; }
done
[[ "$("$bin/postgres" --version)" =~ ^postgres\ \(PostgreSQL\)\ 18\. ]] || exit 2
scratch=$(mktemp -d /tmp/dc-history.XXXXXX)
cleanup() {
    "$bin/pg_ctl" -D "$scratch/data" -m fast -w stop >/dev/null 2>&1 || true
    rm -rf -- "$scratch"
}
trap cleanup EXIT
mkdir -m 700 "$scratch/socket"
free=$(df -Pk "$scratch" | awk 'NR==2 {print $4}')
if (( free < 1048576 + rows*minimum_kib_per_raw )); then
    printf '%s\n' 'Insufficient free space for the disposable history database and WAL.' >&2
    exit 2
fi

unset PGHOST PGHOSTADDR PGPORT PGUSER PGDATABASE PGSERVICE PGSERVICEFILE PGOPTIONS
export LC_ALL=C
"$bin/initdb" -D "$scratch/data" --username=history_admin --auth-local=trust --no-locale --encoding=UTF8 > "$scratch/init.log"
"$bin/pg_ctl" -D "$scratch/data" -l "$scratch/postgres.log" \
    -o "-c listen_addresses= -c unix_socket_directories=$scratch/socket -p 55457 -c dc.history_fixture=on" -w start
psql=( "$bin/psql" -X -v ON_ERROR_STOP=1 -h "$scratch/socket" -p 55457 -U history_admin )
"${psql[@]}" -d postgres -q <<'SQL'
CREATE DATABASE dc_history_fixture;
CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_dispatcher NOLOGIN NOBYPASSRLS;
SQL
psql+=( -d dc_history_fixture )
for migration in 001_ingress 002_parse 003_review 004_dispatch; do
    "${psql[@]}" -qf "src/DeviceConnect.Infrastructure.Postgres/Migrations/$migration.sql"
done
start=$SECONDS
"${psql[@]}" -q -v "rows=$rows" -v "batch=$batch" -f ops/history/seed.sql
seed_seconds=$((SECONDS-start))
"${psql[@]}" -qAt -v "rows=$rows" -v "batch=$batch" -v "seed_seconds=$seed_seconds" -v repetitions=30 \
    -f ops/history/probe.sql > "$scratch/measurements.json"
restore_report=
if [[ $restore == --restore ]]; then
    restore_report="$scratch/restore.json"
    bash ops/history/restore.sh "$bin" "$scratch" "$rows" > "$restore_report"
fi
( set -o noclobber; python3 - "$scratch/measurements.json" "${restore_report:-}" <<'PY'
import json
import os
import platform
import shutil
import sys
with open(sys.argv[1], encoding="utf-8") as source:
    measurements = json.load(source)
try:
    physical_bytes = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
except (ValueError, OSError):
    physical_bytes = None
measurements["host"] = {"os": platform.system(), "release": platform.release(),
                        "architecture": platform.machine(), "logicalCpus": os.cpu_count(), "physicalMemoryBytes": physical_bytes,
                        "scratchVolumeBytes": shutil.disk_usage(sys.argv[1]).total}
if sys.argv[2]:
    with open(sys.argv[2], encoding="utf-8") as source:
        measurements["restore"] = json.load(source)
print(json.dumps(measurements, indent=2))
PY
) > "$report"
printf 'Measured synthetic history report: %s\n' "$report"
