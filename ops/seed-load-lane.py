"""Seed only the generated tenant-B gateway in a fresh disposable ingress fixture."""
import hashlib
import json
import ssl
from pathlib import Path
from uuid import UUID

dev = Path(".dev")
fixture = json.loads((dev / "fixture.json").read_text())
site, = (row for row in fixture["sites"] if row["label"] == "b")
tenant, facility, gateway, assignment, device = (
    str(UUID(site[key])) for key in ("tenantId", "facilityId", "gatewayId", "assignmentId", "deviceId"))
leaf = ssl.PEM_cert_to_DER_cert((dev / "pki/gateway-b.pem").read_text())
fingerprint = hashlib.sha256(leaf).hexdigest()
lock = hashlib.sha256(b"device-connect-synthetic-load-profile-v1").hexdigest()
print(f"""BEGIN;
DO $fresh$
BEGIN
  IF EXISTS (SELECT 1 FROM dc.facility) THEN
    RAISE EXCEPTION 'The synthetic load fixture requires a fresh disposable database.';
  END IF;
END
$fresh$;
INSERT INTO dc.facility VALUES ('{tenant}', '{facility}');
INSERT INTO dc.gateway_identity (tenant_id, facility_id, gateway_id, fingerprint)
VALUES ('{tenant}', '{facility}', '{gateway}', '{fingerprint}');
INSERT INTO dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock, active)
VALUES ('{tenant}', '{facility}', '{assignment}', 1, '{gateway}', '{device}', '{lock}', true);
COMMIT;""")
