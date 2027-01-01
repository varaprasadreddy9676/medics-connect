#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
test -f .dev/.bootstrap-complete && test -f .dev/capture/fixture.json
python3 -B - <<'PY' | ./ops/compose.sh exec -T postgres psql --no-psqlrc -q -v ON_ERROR_STOP=1 -U dc_migrator -d device_connect
import json
from pathlib import Path
import uuid

site = json.loads(Path(".dev/capture/fixture.json").read_text())["site"]
tenant, facility, operator = (str(uuid.UUID(site[key])) for key in ("tenantId", "facilityId", "operatorId"))
print(f"""
UPDATE dc.control_principal SET allowed_scopes=ARRAY(
    SELECT DISTINCT unnest(allowed_scopes || ARRAY['studio:preview','studio:draft'])
)
WHERE tenant_id='{tenant}' AND facility_id='{facility}' AND actor_kind='HUMAN'
    AND subject='{operator}';
""")
PY
python3 -B - <<'PY'
from base64 import b64decode
from hashlib import sha256
import json
import os
from pathlib import Path

fixtures = json.loads(Path('contracts/fixtures/studio-reference-fixtures.v1.json').read_text())
digests = sorted({sha256(b64decode(fixture['evidenceBase64'], validate=True)).hexdigest() for fixture in fixtures})
if set(digests) != {fixture['evidenceSha256'] for fixture in fixtures}:
    raise SystemExit('The checked-in synthetic Studio fixture digest does not match.')
text = '\n'.join(digests) + '\n'
path = Path('.dev/studio/approved-fixtures.txt')
os.umask(0o077)
path.parent.mkdir(exist_ok=True)
try:
    with path.open('x', encoding='ascii') as file:
        file.write(text)
except FileExistsError:
    if path.is_symlink() or path.read_text(encoding='ascii') != text:
        raise SystemExit('A different Studio fixture allowlist already exists. Use a fresh synthetic workspace.')
PY
