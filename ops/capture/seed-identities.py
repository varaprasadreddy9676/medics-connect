"""Seed disposable gateway and Keycloak memberships for the standalone V2 capture run."""
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import CONSUMER_SCOPES, CONTEXT_SCOPES, DEV, HUMAN_SCOPES, ISSUER
from local_http import service_token, wait_for_idp


def literal(value):
    return "'" + value.replace("'", "''") + "'"


def guid(value):
    return literal(str(uuid.UUID(value)))


def membership(site, subject, kind, scopes, destination="NULL"):
    actor = guid(subject)
    scope = "ARRAY[" + ",".join(literal(value) for value in scopes) + "]"
    return f"""INSERT INTO dc.control_principal
    (tenant_id,facility_id,issuer,subject,actor_id,actor_kind,allowed_scopes,destination_id)
VALUES ({guid(site['tenantId'])},{guid(site['facilityId'])},{literal(ISSUER)},{actor}::text,{actor},
    {literal(kind)},{scope},{destination}) ON CONFLICT DO NOTHING;"""


fixture = json.loads((DEV / "fixture.json").read_text())
capture = json.loads((DEV / "capture/fixture.json").read_text())["site"]
web_config_path = DEV / "web/runtime-config.json"
artifact_preview = web_config_path.is_file() and json.loads(web_config_path.read_text()).get("hisCaptureArtifactPreview") is True
if artifact_preview and os.environ.get("COMPOSE_PROJECT_NAME") != "device-connect-capture-smoke":
    raise SystemExit("Artifact preview identity grants require the disposable capture smoke project.")
wait_for_idp()
_, context = service_token("dc-context-demo", DEV / "auth/context-client-secret", CONTEXT_SCOPES)
_, consumer = service_token("dc-consumer-demo", DEV / "consumer/configuration/client-secret", CONSUMER_SCOPES)
print("BEGIN;")
for site in fixture["sites"]:
    tenant, facility = guid(site["tenantId"]), guid(site["facilityId"])
    # The DER certificate is the exact synthetic client identity.
    certificate = DEV / ("edge/a" if site["label"] == "a" else "edge/b") / "gateway-client.der"
    fingerprint = hashlib.sha256(certificate.read_bytes()).hexdigest()
    if fingerprint != site["certificateSha256"]:
        raise SystemExit("Synthetic gateway certificate fingerprint differs from its fixture.")
    print(f"""INSERT INTO dc.facility VALUES ({tenant},{facility}) ON CONFLICT DO NOTHING;
INSERT INTO dc.gateway_identity (tenant_id,facility_id,gateway_id,fingerprint)
VALUES ({tenant},{facility},{guid(site['gatewayId'])},{literal(fingerprint)}) ON CONFLICT DO NOTHING;""")
    print(membership(site, site["operatorId"], "HUMAN", HUMAN_SCOPES))

tenant, facility, destination = guid(capture["tenantId"]), guid(capture["facilityId"]), guid(fixture["destinationId"])
print(f"""INSERT INTO dc.destination
    (tenant_id,facility_id,destination_id,enabled,idempotent,approved_origin,key_id)
VALUES ({tenant},{facility},{destination},true,true,'https://consumer:8555/',{literal(fixture['routeKeyId'])})
ON CONFLICT DO NOTHING;""")
print(membership(capture, context["sub"], "CONTEXT_CLIENT", CONTEXT_SCOPES))
print(membership(capture, consumer["sub"], "DESTINATION_CLIENT", CONSUMER_SCOPES, destination))
if artifact_preview:
    print(f"""INSERT INTO dc.artifact_quota (tenant_id,byte_limit,upload_limit)
VALUES ({tenant},268435456,2) ON CONFLICT (tenant_id) DO NOTHING;
UPDATE dc.control_principal
SET allowed_scopes=array_append(allowed_scopes,'artifact:read')
WHERE tenant_id={tenant} AND facility_id={facility} AND subject={guid(capture['operatorId'])}::text
    AND actor_id={guid(capture['operatorId'])} AND actor_kind='HUMAN'
    AND 'capture:request'=ANY(allowed_scopes) AND NOT 'artifact:read'=ANY(allowed_scopes);""")
print("COMMIT;")
