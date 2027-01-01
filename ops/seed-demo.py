"""Bind generated synthetic fixtures to real Keycloak-issued subjects and signed profile locks."""
import hashlib
import json
import re
import subprocess
import uuid

from bootstrap import CONSUMER_SCOPES, CONTEXT_SCOPES, DEV, HUMAN_SCOPES, ISSUER
from local_http import service_token, wait_for_idp


def digest(path):
    with path.open("rb") as contents:
        return hashlib.file_digest(contents, "sha256").hexdigest()


def literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def guid(value):
    return literal(str(uuid.UUID(value)))


def sha(value):
    if re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("Invalid synthetic fixture SHA-256.")
    return literal(value)


def principal(subject, site, kind, scopes, destination="NULL"):
    columns = ", ".join([literal(ISSUER), guid(subject), guid(site["tenantId"]), guid(site["facilityId"]),
                         guid(subject), literal(kind), "ARRAY[" + ", ".join(map(literal, scopes)) + "]", destination])
    print(f"""INSERT INTO dc.control_principal (issuer, subject, tenant_id, facility_id, actor_id,
        actor_kind, allowed_scopes, destination_id) VALUES ({columns}) ON CONFLICT DO NOTHING;""")


def sign_verify(path, p7s):
    signer = DEV / "pki/assignment-authority.pem"
    subprocess.run(["openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", str(p7s),
                    "-content", str(path), "-nointern", "-certfile", str(signer), "-CAfile", str(signer),
                    "-purpose", "any", "-out", "/dev/null"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True)


def main():
    approval = json.loads((DEV / "plugin/approval.json").read_text())
    if digest(DEV / "plugin/input/reference.dcplugin") != approval["packageSha256"]:
        raise RuntimeError("The signed reference package differs from the approved archive digest.")
    fixture = json.loads((DEV / "fixture.json").read_text())
    for site in fixture["sites"]:
        edge = DEV / "edge" / site["label"]
        sign_verify(edge / "profile-lock.json", edge / "profile-lock.p7s")
        sign_verify(edge / "assignment.json", edge / "assignment.p7s")
        approved_lock = next(lock for lock in approval["locks"] if lock["tenantId"] == site["tenantId"])
        lock = json.loads((edge / "profile-lock.json").read_text())
        assignment = json.loads((edge / "assignment.json").read_text())
        if (digest(edge / "profile-lock.json") != approved_lock["profileLockSha256"] or
            assignment["profileLockSha256"] != approved_lock["profileLockSha256"] or
            lock["scope"] != {key: site[key] for key in ("tenantId", "facilityId")} or
            lock["parser"]["manifestSha256"] != approval["manifestSha256"] or
            lock["parser"]["parserPackageSha256"] != approval["packageSha256"] or
            digest(edge / "gateway-client.der") != site["certificateSha256"]):
            raise RuntimeError("One or more signed synthetic identities or locks differ from the approved fixture.")
    wait_for_idp()
    _, context = service_token("dc-context-demo", DEV / "auth/context-client-secret", CONTEXT_SCOPES)
    _, consumer = service_token("dc-consumer-demo", DEV / "consumer/configuration/client-secret", CONSUMER_SCOPES)

    print("BEGIN;")
    for site in fixture["sites"]:
        tenant, facility = guid(site["tenantId"]), guid(site["facilityId"])
        gateway, fingerprint = guid(site["gatewayId"]), sha(site["certificateSha256"])
        assignment, device = guid(site["assignmentId"]), guid(site["deviceId"])
        lock_digest = sha(next(lock["profileLockSha256"] for lock in approval["locks"] if lock["tenantId"] == site["tenantId"]))
        print(f"""INSERT INTO dc.facility VALUES ({tenant}, {facility}) ON CONFLICT DO NOTHING;
INSERT INTO dc.gateway_identity (tenant_id, facility_id, gateway_id, fingerprint)
VALUES ({tenant}, {facility}, {gateway}, {fingerprint}) ON CONFLICT DO NOTHING;
INSERT INTO dc.profile_lock (tenant_id, facility_id, profile_lock, plugin_id, package_version, manifest_sha256,
    parser_package_sha256, mapping_version, context_issuer)
VALUES ({tenant}, {facility}, {lock_digest}, 'dc.parser.sim-line', '1.0.0', {sha(approval['manifestSha256'])},
    {sha(approval['packageSha256'])}, '1.0.0', 'urn:dc:demo:order') ON CONFLICT DO NOTHING;
INSERT INTO dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock, active)
VALUES ({tenant}, {facility}, {assignment}, 1, {gateway}, {device}, {lock_digest}, true) ON CONFLICT DO NOTHING;""")
        principal(site["operatorId"], site, "HUMAN", HUMAN_SCOPES)
    site = fixture["sites"][0]
    tenant, facility, destination = guid(site["tenantId"]), guid(site["facilityId"]), guid(fixture["destinationId"])
    print(f"""INSERT INTO dc.worker_scope_grant VALUES ('dc_worker_login', {tenant}, {facility}),
    ('dc_dispatcher_login', {tenant}, {facility}) ON CONFLICT DO NOTHING;
INSERT INTO dc.destination (tenant_id, facility_id, destination_id, enabled, idempotent, approved_origin, key_id)
VALUES ({tenant}, {facility}, {destination}, true, true, 'https://consumer:8555/', {literal(fixture['routeKeyId'])})
ON CONFLICT DO NOTHING;""")
    principal(context["sub"], site, "CONTEXT_CLIENT", CONTEXT_SCOPES)
    principal(consumer["sub"], site, "DESTINATION_CLIENT", CONSUMER_SCOPES, destination)
    print("COMMIT;")


if __name__ == "__main__":
    main()
