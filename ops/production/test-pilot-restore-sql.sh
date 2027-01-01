#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."

pg_bin=${DC_TEST_POSTGRES_BIN:-$(pg_config --bindir)}
scratch=$(mktemp -d /tmp/dc-pilot-restore.XXXXXX)
cleanup() {
    "$pg_bin/pg_ctl" -D "$scratch/data" -m fast -w stop >/dev/null 2>&1 || true
    rm -rf "$scratch"
}
trap cleanup EXIT
mkdir -m 700 "$scratch/socket"
"$pg_bin/initdb" -D "$scratch/data" --username=dc_fixture_admin \
    --auth-local=trust --auth-host=scram-sha-256 --no-locale > "$scratch/init.log"
"$pg_bin/pg_ctl" -D "$scratch/data" -l "$scratch/postgres.log" \
    -o "-c listen_addresses= -c unix_socket_directories=$scratch/socket -p 55446" -w start
connection=(-h "$scratch/socket" -p 55446 -U dc_fixture_admin)
sql=("$pg_bin/psql" "${connection[@]}" -XqAt -v ON_ERROR_STOP=1)
source_db=device_connect
restore_db=dc_pilot_restored
tenant=71000000-0000-4000-8000-000000000001
other_tenant=72000000-0000-4000-8000-000000000001
facility=71000000-0000-4000-8000-000000000002
route_id=71000000-0000-4000-8000-000000000003
event=71000000-0000-4000-8000-000000000004

render_queries() {
    python3 -B - "$@" <<'PY'
import importlib.util
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("pilot", Path("ops/production/verify-pilot.py"))
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)
for query in sys.argv[2:]:
    print(pilot.route_query(query, sys.argv[1]))
PY
}

snapshot() {
    "${sql[@]}" -d "$1" -v "tenant=$2" -v "facility=$facility" -v "route=$route_id" \
        -v "event=$event" -v "route_kind=$3" -f "$scratch/$3.sql"
}

assert_fence() {
    python3 -B - "$1" "$2" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
if len(lines) != 1:
    raise SystemExit("An absent capture must return zero receipt rows and exactly one queue summary.")
summary = json.loads(lines[0])
expected = {"captureParser", "captureCommand", "legacyParser", "legacyDelivery",
            "ownershipGrant", "assignmentFence", "selectedRoute"}
if set(summary) != expected:
    raise SystemExit("The queue summary is missing expected groups.")
empty = {"rowCount": 0, "sha256": hashlib.sha256(b"").hexdigest()}
for group, value in summary.items():
    if group == "assignmentFence" and sys.argv[2] == "present":
        if value["rowCount"] != 1 or value["sha256"] == empty["sha256"]:
            raise SystemExit("The selected site fence is missing from the queue summary.")
    elif value != empty:
        raise SystemExit(f"Unexpected pending records in {group}.")
PY
}

for route in direct relay; do
    render_queries "$route" pilot-restore-evidence.sql pilot-restore-pending.sql > "$scratch/$route.sql"
    printf 'ROLLBACK;\n' >> "$scratch/$route.sql"
    render_queries "$route" pilot-load.sql > "$scratch/load.sql"
    "${sql[@]}" -d postgres -c "CREATE DATABASE $source_db"
    # Roles are cluster-wide and remain available when the next profile is applied.
    if [[ $route == direct ]]; then
        "${sql[@]}" -d "$source_db" -f ops/production/roles.sql
    fi
    python3 -B ops/migration-batch.py "--private-$route" | "${sql[@]}" -d "$source_db" -f -
    "${sql[@]}" -d "$source_db" -v "tenant=$tenant" -v "other_tenant=$other_tenant" -v "facility=$facility" <<'SQL'
INSERT INTO dc.facility (tenant_id,facility_id) VALUES (:'tenant',:'facility'),(:'other_tenant',:'facility');
INSERT INTO dc.gateway_identity (tenant_id,facility_id,gateway_id,fingerprint)
VALUES (:'tenant',:'facility','71000000-0000-4000-8000-000000000005',repeat('a',64));
INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
VALUES (:'tenant',:'facility','71000000-0000-4000-8000-000000000006',1,
    '71000000-0000-4000-8000-000000000005','71000000-0000-4000-8000-000000000007',repeat('b',64),true);
SQL
    "${sql[@]}" -d "$source_db" -v "tenant=$tenant" -v "facility=$facility" -v "route=$route_id" \
        -v "assignment=71000000-0000-4000-8000-000000000006" -v "generation=1" \
        -v "window_start=2000-01-01T00:00:00Z" -v "window_end=2000-01-01T01:00:00Z" \
        -f "$scratch/load.sql" | python3 -B -c 'import json,sys; m=json.load(sys.stdin)
if m["routeEnabled"] or not m["windowEnded"] or m["capturedCount"] or m["p95ReceiptMs"] is not None:
    raise SystemExit("An empty cohort or missing route produced false load evidence.")'
    snapshot "$source_db" "$tenant" "$route" > "$scratch/original.json"
    assert_fence "$scratch/original.json" present
    snapshot "$source_db" "$other_tenant" "$route" > "$scratch/foreign.json"
    assert_fence "$scratch/foreign.json" absent

    "$pg_bin/pg_dump" "${connection[@]}" -d "$source_db" -Fc -f "$scratch/source.dump"
    "${sql[@]}" -d postgres -c "CREATE DATABASE $restore_db"
    "$pg_bin/pg_restore" "${connection[@]}" -d "$restore_db" --exit-on-error --single-transaction "$scratch/source.dump"
    snapshot "$restore_db" "$tenant" "$route" > "$scratch/restored.json"
    cmp -s "$scratch/original.json" "$scratch/restored.json"
    "${sql[@]}" -d "$restore_db" -c 'UPDATE dc.assignment SET expected_sequence = expected_sequence + 1'
    snapshot "$restore_db" "$tenant" "$route" > "$scratch/changed.json"
    assert_fence "$scratch/changed.json" present
    if cmp -s "$scratch/original.json" "$scratch/changed.json"; then
        echo "The $route fingerprint ignored a restored assignment sequence change." >&2
        exit 1
    fi
    "${sql[@]}" -d postgres -c "DROP DATABASE $restore_db" -c "DROP DATABASE $source_db"
    printf 'PASS %s PostgreSQL restore SQL, absent receipt, tenant scope and changed fence detection.\n' "$route"
done
