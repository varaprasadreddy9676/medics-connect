"""Activate the exact reference profile and grants in the disposable synthetic database."""
import datetime as dt
import json
import re
import uuid
from pathlib import Path

fixture = json.loads(Path(".dev/capture/fixture.json").read_text())
site = fixture["site"]
approval = fixture["approval"]


def guid(value):
    return "'" + str(uuid.UUID(value)) + "'"


def sha(value):
    if re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise SystemExit("Invalid staged synthetic digests.")
    return "'" + value + "'"


def utc(value):
    parsed = dt.datetime.fromisoformat(value)
    if parsed.utcoffset() != dt.timedelta(0):
        raise SystemExit("Synthetic grants require canonical UTC validity.")
    return "'" + parsed.isoformat() + "'"


tenant, facility, gateway, assignment, device = (guid(site[name]) for name in
    ("tenantId","facilityId","gatewayId","assignmentId","deviceId"))
profile = sha(fixture["profileLockSha256"])
manifest = sha(approval["manifestSha256"])
package = sha(approval["packageSha256"])
version = approval["packageVersion"]
if not re.fullmatch(r"2\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})", version):
    raise SystemExit("Invalid staged synthetic V2 package version.")
print(f"""
BEGIN;
GRANT dc_capture_worker TO dc_capture_worker_login;
INSERT INTO dc.worker_scope_grant (worker_name,tenant_id,facility_id)
VALUES ('dc_capture_worker_login',{tenant},{facility}) ON CONFLICT DO NOTHING;
INSERT INTO dc.profile_lock (tenant_id,facility_id,profile_lock,plugin_id,package_version,
    manifest_sha256,parser_package_sha256,mapping_version,context_issuer)
VALUES ({tenant},{facility},{profile},'dc.parser.sim-capture','{version}',{manifest},{package},'2.0.0','urn:dc:demo:order')
ON CONFLICT DO NOTHING;
INSERT INTO dc.capture_parse_profile (tenant_id,facility_id,profile_lock,plugin_id,package_version,
    parser_manifest_sha256,parser_package_sha256,mapping_version,context_issuer)
VALUES ({tenant},{facility},{profile},'dc.parser.sim-capture','{version}',{manifest},{package},'2.0.0','urn:dc:demo:order')
ON CONFLICT DO NOTHING;
INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active)
VALUES ({tenant},{facility},{assignment},1,{gateway},{device},{profile},true) ON CONFLICT DO NOTHING;
INSERT INTO dc.authorized_ownership_grant (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,
    gateway_cert_sha256,profile_lock,grant_sha256,trust_epoch,active_from,active_until)
VALUES ({tenant},{facility},{assignment},1,{gateway},{device},{sha(site["certificateSha256"])},{profile},
    {sha(fixture["grantSha256"])},1,{utc(fixture["activeFrom"])},{utc(fixture["activeUntil"])}) ON CONFLICT DO NOTHING;
INSERT INTO dc.capture_capability_grant (tenant_id,facility_id,profile_lock,device_id,capability)
VALUES ({tenant},{facility},{profile},{device},'REFERENCE_ACQUIRE'),
    ({tenant},{facility},{profile},{device},'REFERENCE_RECEIVE') ON CONFLICT DO NOTHING;
INSERT INTO dc.context_issuer_grant (tenant_id,facility_id,actor_id,issuer)
SELECT tenant_id,facility_id,actor_id,'urn:dc:demo:order' FROM dc.control_principal
WHERE tenant_id={tenant} AND facility_id={facility} AND actor_kind='CONTEXT_CLIENT' ON CONFLICT DO NOTHING;
UPDATE dc.control_principal SET allowed_scopes=array_append(allowed_scopes,'capture:request')
    WHERE tenant_id={tenant} AND facility_id={facility} AND actor_kind='HUMAN'
    AND subject={guid(site["operatorId"])}::text AND NOT 'capture:request'=ANY(allowed_scopes);
COMMIT;
""")
