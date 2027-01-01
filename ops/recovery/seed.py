"""Seed only the explicitly generated, separately scoped synthetic recovery registry."""
import base64
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import URLError
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import DEV
from local_http import HttpRefusal, request


def lit(value):
    return "'" + str(value).replace("'", "''") + "'"


def guid(value):
    return lit(str(uuid.UUID(value)))


def sha(value):
    if re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise SystemExit("Invalid synthetic recovery digest.")
    return lit(value)


def bytea(path):
    return f"decode('{path.read_bytes().hex()}','hex')"


def authorize_import_client(issuer, directory):
    metadata = issuer + "/.well-known/openid-configuration"
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            discovery = request(metadata)
        except (URLError, HttpRefusal, TimeoutError):
            time.sleep(2)
            continue
        token_endpoint = issuer + "/protocol/openid-connect/token"
        if discovery.get("issuer") != issuer or discovery.get("token_endpoint") != token_endpoint:
            raise SystemExit("Unexpected synthetic recovery issuer discovery response.")
        grant = request(token_endpoint, form=dict(grant_type="client_credentials", client_id="dc-recovery-import",
            client_secret=(directory / "import-client-secret").read_text().strip()))
        # Only provision the subject just returned by the fixed, CA-pinned local identity provider.
        claims = grant["access_token"].split(".")
        if len(claims) != 3 or len(claims[1]) > 24_000:
            raise SystemExit("Unexpected synthetic recovery access token.")
        identity = json.loads(base64.urlsafe_b64decode(claims[1] + "=" * (-len(claims[1]) % 4)))
        audience = identity.get("aud")
        if (identity.get("iss") != issuer or identity.get("azp") != "dc-recovery-import" or
            not (audience == "device-connect-recovery" or isinstance(audience, list) and "device-connect-recovery" in audience) or
            "recovery:import" not in identity.get("scope", "").split()):
            raise SystemExit("The synthetic importer has incorrect token grants.")
        return str(uuid.UUID(identity["sub"]))
    raise SystemExit("The synthetic recovery identity provider did not become ready.")


def main():
    directory = DEV / "recovery"
    old = directory / "synthetic-source"
    fixture = json.loads((directory / "fixture.json").read_text())
    importer = authorize_import_client(fixture["issuer"], directory)
    importer_file = directory / "importer-actor-id"
    if importer_file.exists() and importer_file.read_text().strip() != importer:
        raise SystemExit("The seeded importer identity changed. Initialize a new isolated synthetic fixture.")
    if not importer_file.exists():
        with importer_file.open("x") as output:
            output.write(importer + "\n")

    tenant, facility, origin, gateway, assignment, device, next_gateway, next_assignment = (
        guid(fixture[name]) for name in ("tenant", "facility", "origin", "gateway", "assignment", "device",
                                         "newGateway", "newAssignment"))
    profile = sha(fixture["profileLockSha256"])
    recipient = lit(fixture["recipientKeyId"])
    print(f"""BEGIN;
INSERT INTO dc.facility(tenant_id, facility_id) VALUES ({tenant}, {facility}) ON CONFLICT DO NOTHING;
INSERT INTO dc.gateway_identity(tenant_id, facility_id, gateway_id, fingerprint, revoked_at) VALUES
    ({tenant}, {facility}, {gateway}, {sha(fixture['previousGatewayFingerprint'])}, clock_timestamp()),
    ({tenant}, {facility}, {next_gateway}, {sha(fixture['newGatewayFingerprint'])}, NULL) ON CONFLICT DO NOTHING;
INSERT INTO dc.assignment (tenant_id, facility_id, assignment_id, generation, gateway_id, device_id, profile_lock, active)
VALUES ({tenant}, {facility}, {assignment}, 1, {gateway}, {device}, {profile}, false),
       ({tenant}, {facility}, {next_assignment}, 2, {next_gateway}, {device}, {profile}, true)
ON CONFLICT DO NOTHING;
INSERT INTO dc.recovery_recipient(tenant_id, facility_id, key_id, public_key_sha)
VALUES ({tenant}, {facility}, {recipient}, {sha(fixture['recipientPublicKeySha256'])}) ON CONFLICT DO NOTHING;
INSERT INTO dc.recovery_origin (tenant_id, facility_id, origin_id, gateway_id, assignment_id, generation,
    device_id, profile_lock, original_assignment_sha, original_assignment, assignment_signature, assignment_signer_sha,
    assignment_verified_at, assignment_trust_expires_at, export_signer_sha, export_trust_expires_at, isolation_evidence_sha)
VALUES ({tenant}, {facility}, {origin}, {gateway}, {assignment}, 1, {device}, {profile},
    {sha(fixture['originalAssignmentSha256'])}, {bytea(old / 'original-assignment.json')}, {bytea(old / 'original-assignment.p7s')},
    {sha(fixture['assignmentSignerSha256'])}, {lit(fixture['assignmentVerifiedAtUtc'])}, {lit(fixture['trustExpiresAtUtc'])},
    {sha(fixture['exportSignerSha256'])}, {lit(fixture['trustExpiresAtUtc'])},
    {sha(fixture['isolationEvidenceSha256'])}) ON CONFLICT DO NOTHING;""")
    for subject, role, client in [(fixture["requester"], "REQUESTER", "dc-recovery-operators"),
                                   (fixture["reviewer"], "REVIEWER", "dc-recovery-operators"),
                                   (importer, "IMPORTER", "dc-recovery-import")]:
        print(f"""INSERT INTO dc.recovery_principal(issuer, subject, client_id, tenant_id, facility_id, actor_id, role)
VALUES ({lit(fixture['issuer'])}, {guid(subject)}, {lit(client)}, {tenant}, {facility}, {guid(subject)}, {lit(role)})
ON CONFLICT DO NOTHING;""")
    print("COMMIT;")


if __name__ == "__main__":
    main()
