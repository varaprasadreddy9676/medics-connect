#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
[[ $# == 0 ]] || { echo 'Usage: ./scripts/test-backup-restore.sh' >&2; exit 2; }
[[ -f .dev/fixture.json && -f .dev/compose.env ]] || { echo 'Bootstrap the synthetic Compose project first.' >&2; exit 2; }
if [[ -n ${DOCKER_HOST:-} ]]; then
    endpoint=$DOCKER_HOST
else
    endpoint=$(docker context inspect "$(docker context show)" --format '{{.Endpoints.docker.Host}}')
fi
[[ $endpoint == unix://* ]] || { echo 'Use the local Unix-socket Docker engine.' >&2; exit 2; }
source_db=$(./ops/compose.sh -f compose.yaml ps --status running -q postgres)
[[ $source_db =~ ^[a-f0-9]{12,64}$ ]] || { echo 'Exactly one running synthetic Postgres service is required.' >&2; exit 2; }
image=$(docker inspect --format '{{.Image}}' "$source_db")
[[ $image =~ ^sha256:[a-f0-9]{64}$ ]] || exit 2
scratch=$(mktemp -d "${TMPDIR:-/tmp}/dc-restore.XXXXXXXX")
target=""
cleanup() {
    if [[ -n $target ]]; then docker rm -fv "$target" >/dev/null; fi
    rm -rf "$scratch"
}
trap cleanup EXIT

source_sql() {
    docker exec -i "$source_db" psql -X -qAt -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect "$@"
}
target_sql() {
    docker exec -i "$target" psql -X -qAt -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect "$@"
}
fixture=$(python3 - <<'PYTHON'
import json
import uuid
from pathlib import Path

sites = json.loads(Path(".dev/fixture.json").read_text())["sites"]
assert [site["label"] for site in sites] == ["a", "b"]
print(*(uuid.UUID(site[name]) for site in sites for name in ("tenantId", "facilityId")))
PYTHON
)
read -r tenant_a facility_a tenant_b facility_b <<< "$fixture"
if ! source_sql -v "tenant_a=$tenant_a" -v "facility_a=$facility_a" -v "tenant_b=$tenant_b" -v "facility_b=$facility_b" <<'SQL' | grep -qx t
SELECT current_database() = 'device_connect' AND current_user = 'dc_migrator'
  AND (SELECT count(*) = 2 FROM dc.facility)
  AND EXISTS (SELECT 1 FROM dc.facility WHERE tenant_id = :'tenant_a'::uuid AND facility_id = :'facility_a'::uuid)
  AND EXISTS (SELECT 1 FROM dc.facility WHERE tenant_id = :'tenant_b'::uuid AND facility_id = :'facility_b'::uuid)
  AND EXISTS (SELECT 1 FROM dc.consumer_receipt)
  AND (SELECT count(*) <= 512 FROM dc.raw_record);
SQL
then
    echo 'Complete the bounded synthetic demo before running the backup drill.' >&2
    exit 2
fi
cat > "$scratch/reconcile.sql" <<'SQL'
BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET LOCAL TIME ZONE 'UTC';
SET LOCAL bytea_output TO 'hex';
SET LOCAL statement_timeout TO '15s';
SELECT format(
  'SELECT %L, count(*), encode(sha256(convert_to(COALESCE(string_agg(row_json, E''\n'' ORDER BY row_json COLLATE "C"), ''''), ''UTF8'')), ''hex'')
   FROM (SELECT to_jsonb(row_value)::text AS row_json FROM %I.%I AS row_value) AS rows_to_verify',
  schemaname || '.' || tablename, schemaname, tablename)
FROM pg_tables
WHERE schemaname = 'dc' OR (schemaname = 'public' AND tablename = 'dc_schema_migration')
ORDER BY schemaname, tablename
\gexec
SELECT 'security', n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity, pg_get_userbyid(c.relowner)
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
WHERE n.nspname='dc' AND c.relkind='r' ORDER BY c.relname;
SELECT 'grants', c.relname, pg_get_userbyid(a.grantor), pg_get_userbyid(a.grantee), a.privilege_type, a.is_grantable
FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
CROSS JOIN LATERAL aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) a
WHERE n.nspname='dc' AND c.relkind='r' ORDER BY 2,3,4,5,6;
SELECT 'policies', schemaname, tablename, policyname, roles, cmd, qual, with_check
FROM pg_policies WHERE schemaname='dc' ORDER BY tablename, policyname;
COMMIT;
SQL
source_sql < "$scratch/reconcile.sql" > "$scratch/before"
docker exec "$source_db" pg_dump --format=custom --compress=3 --lock-wait-timeout=10s     -U dc_migrator -d device_connect > "$scratch/device-connect.dump"
source_sql < "$scratch/reconcile.sql" > "$scratch/after"
cmp -s "$scratch/before" "$scratch/after" ||
    { echo 'Source changed during the drill. Wait for synthetic queues to settle and retry.' >&2; exit 1; }

target=$(docker run --detach --network none --no-healthcheck --label org.deviceconnect.purpose=synthetic-restore     -e POSTGRES_USER=dc_migrator -e POSTGRES_DB=device_connect -e POSTGRES_HOST_AUTH_METHOD=trust "$image")
[[ $target =~ ^[a-f0-9]{64}$ ]] || exit 1
ready=0
for ((attempt=0; attempt<45; attempt++)); do
    # TCP loopback is reachable only inside the new, unnetworked container; it excludes the temporary initdb server.
    if docker exec "$target" pg_isready -q -h 127.0.0.1 -U dc_migrator -d device_connect; then
        ready=1
        break
    fi
    sleep 1
done
[[ $ready == 1 ]] || { echo 'Isolated restore database did not become ready.' >&2; exit 1; }
target_sql <<'SQL'
CREATE ROLE dc_ingress NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_control NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_worker NOLOGIN NOBYPASSRLS;
CREATE ROLE dc_dispatcher NOLOGIN NOBYPASSRLS;
REVOKE CONNECT ON DATABASE device_connect FROM PUBLIC;
GRANT CONNECT ON DATABASE device_connect TO dc_ingress, dc_control, dc_worker, dc_dispatcher;
SQL
docker exec -i "$target" pg_restore --exit-on-error --single-transaction -U dc_migrator -d device_connect     < "$scratch/device-connect.dump"
target_sql < "$scratch/reconcile.sql" > "$scratch/restored"
cmp -s "$scratch/before" "$scratch/restored" ||
    { echo 'Restored evidence or access controls differ from the source.' >&2; exit 1; }
target_sql <<'SQL' | grep -qx '0'
SET ROLE dc_ingress;
SELECT count(*) FROM dc.raw_record;
SQL
printf '%s\n' 'PASS isolated PostgreSQL restore: exact synthetic rows, migration ledger, owners, grants, policies, and unscoped RLS denial.'
