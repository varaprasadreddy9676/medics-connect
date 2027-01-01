"""Seed the narrowly scoped identities from the generated synthetic enrollment realm."""

import base64
import json
from pathlib import Path
import re
import sys
import time
from urllib.error import URLError
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from local_http import HttpRefusal, request
from setup import AUDIENCE, DEV, ISSUE, ISSUER, REVOKE, SMOKE_CLIENT


def quote(value):
    return "'" + value.replace("'", "''") + "'"


def guid(value):
    return quote(str(uuid.UUID(value)))


def smoke_subject(directory):
    metadata = ISSUER + "/.well-known/openid-configuration"
    token_endpoint = ISSUER + "/protocol/openid-connect/token"
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            discovery = request(metadata)
        except (URLError, HttpRefusal, TimeoutError):
            time.sleep(2)
            continue
        if discovery.get("issuer") != ISSUER or discovery.get("token_endpoint") != token_endpoint:
            raise SystemExit("The synthetic enrollment discovery endpoint differs from the pinned issuer.")
        response = request(token_endpoint, form=dict(grant_type="client_credentials", client_id=SMOKE_CLIENT,
            client_secret=(directory / "smoke-client-secret").read_text().strip()))
        # This response is from the pinned synthetic TLS discovery/token issuer, not an input JWT.
        parts = response["access_token"].split(".")
        if len(parts) != 3 or len(parts[1]) > 24_000:
            raise SystemExit("The synthetic enrollment issuer returned an invalid token envelope.")
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
        audience = claims.get("aud")
        if (claims.get("iss") != ISSUER or claims.get("azp") != SMOKE_CLIENT or
            not (audience == AUDIENCE or isinstance(audience, list) and AUDIENCE in audience) or
            not {ISSUE, REVOKE}.issubset(claims.get("scope", "").split())):
            raise SystemExit("The synthetic enrollment smoke identity lacks its enrolled scopes.")
        return str(uuid.UUID(claims["sub"]))
    raise SystemExit("The synthetic enrollment realm did not become ready.")


def main():
    directory = DEV / "enrollment"
    if directory.is_symlink() or not (directory / "fixture.json").is_file():
        raise SystemExit("Generate the synthetic enrollment configuration before seeding.")
    fixture = json.loads((directory / "fixture.json").read_text())
    base = json.loads((DEV / "fixture.json").read_text())
    source, = [site for site in base["sites"] if site["label"] == "a"]
    if (fixture["issuer"], fixture["audience"], fixture["smokeClientId"], fixture["tenantId"], fixture["facilityId"]) != (
        ISSUER, AUDIENCE, SMOKE_CLIENT, source["tenantId"], source["facilityId"]
    ):
        raise SystemExit("Enrollment seed does not match the active synthetic site.")
    tenant, facility = guid(fixture["tenantId"]), guid(fixture["facilityId"])
    legacy = guid(fixture["legacyGatewayId"])
    fingerprint = fixture["legacyFingerprint"]
    if re.fullmatch(r"[a-f0-9]{64}", fingerprint) is None:
        raise SystemExit("The exact legacy synthetic gateway fingerprint is invalid.")
    subject = smoke_subject(directory)
    actor_file = directory / "smoke-actor-id"
    if actor_file.exists():
        if actor_file.is_symlink() or actor_file.read_text().strip() != subject:
            raise SystemExit("The synthetic smoke actor changed. Initialize a fresh fixture.")
    else:
        with actor_file.open("x") as output:
            output.write(subject + "\n")

    print(f"""BEGIN;
INSERT INTO dc.facility (tenant_id,facility_id) VALUES ({tenant},{facility}) ON CONFLICT DO NOTHING;
INSERT INTO dc.gateway_identity (tenant_id,facility_id,gateway_id,fingerprint)
VALUES ({tenant},{facility},{legacy},{quote(fingerprint)}) ON CONFLICT DO NOTHING;""")
    for identifier, issue, revoke in (
        (fixture["operatorId"], "true", "false"),
        (fixture["securityId"], "false", "true"),
        (subject, "true", "true"),
    ):
        print(f"""INSERT INTO dc.enrollment_provisioner (issuer,subject_id,tenant_id,facility_id,can_issue,can_revoke)
VALUES ({quote(ISSUER)},{guid(identifier)},{tenant},{facility},{issue},{revoke}) ON CONFLICT DO NOTHING;""")
    print("COMMIT;")


if __name__ == "__main__":
    main()
