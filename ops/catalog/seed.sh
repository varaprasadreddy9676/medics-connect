#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
test -f .dev/catalog/database-role.sql && test -f .dev/.bootstrap-complete
./ops/compose.sh exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect \
    < .dev/catalog/database-role.sql
python3 -B - <<'PY' | ./ops/compose.sh exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
import json
from pathlib import Path
import uuid

fixture = json.loads(Path(".dev/fixture.json").read_text())
site, = (item for item in fixture["sites"] if item["label"] == "a")
tenant, facility, operator = (str(uuid.UUID(site[key])) for key in ("tenantId", "facilityId", "operatorId"))
print(f"""
UPDATE dc.control_principal SET allowed_scopes=array_append(allowed_scopes,'catalog:read')
WHERE tenant_id='{tenant}' AND facility_id='{facility}' AND actor_kind='HUMAN'
    AND subject='{operator}' AND NOT 'catalog:read'=ANY(allowed_scopes);
""")
PY
printf '%s\n' 'Provisioned the dedicated catalog login and synthetic reader grant.'
