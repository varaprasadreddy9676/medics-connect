"""Prepare the isolated synthetic Studio browser fixture before realm import."""
from base64 import b64encode
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bootstrap


def literal(value):
    return "'" + str(value).replace("'", "''") + "'"


def guid():
    return str(uuid.uuid4())


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def main():
    dev = bootstrap.DEV
    work = dev / "studio"
    if not (dev / ".bootstrap-complete").is_file() or work.exists():
        raise SystemExit("Use a fresh bootstrapped workspace for the Studio browser fixture.")
    if not json.loads((dev / "web/runtime-config.json").read_text()).get("studio"):
        raise SystemExit("Prepare the web console with --studio before importing the realm.")
    parser_dir = dev / "capture-parser"
    approved = json.loads((parser_dir / "approval.json").read_text())
    if (approved.get("pluginId"), approved.get("packageVersion"), approved.get("mappingVersion")) != (
            "dc.parser.sim-capture", "2.0.0", "2.0.0"):
        raise SystemExit("The approved Studio fixture requires the signed V2 reference parser.")
    manifest = approved["manifestSha256"]
    archive = approved["packageSha256"]
    with (parser_dir / "input/reference.dcplugin").open("rb") as published:
        actual_archive = hashlib.file_digest(published, "sha256").hexdigest()
    if not re.fullmatch(r"[0-9a-f]{64}", manifest) or archive != actual_archive:
        raise SystemExit("The parser archive or manifest hash differs from the staged approval.")

    os.umask(0o077)
    realm_file = dev / "auth/device-connect-realm.json"
    realm = json.loads(realm_file.read_text())
    roles = {
        "author": ["studio:preview", "studio:draft"],
        "reviewer": ["studio:preview", "studio:review"],
        "publisher": ["studio:preview", "studio:publish"],
        "deployer": ["studio:preview", "studio:deploy"],
        "outside": ["studio:preview"],
    }
    web_client, = (client for client in realm["clients"] if client["clientId"] == "dc-web")
    if any(not set(scopes).issubset(web_client["defaultClientScopes"]) for scopes in roles.values()):
        raise SystemExit("The synthetic browser client is missing Studio scopes.")
    if any(user["username"].startswith("studio-reference-") for user in realm["users"]):
        raise SystemExit("Studio roles are already present in this realm fixture.")

    work.mkdir(mode=0o700)
    signing = work / "signer"
    signing.mkdir(mode=0o700)
    _, cert = bootstrap.authority(signing / "publication", "Studio publication", purpose="signer")
    signer_hash = bootstrap.certificate_digest(cert, work / "publication.cer")

    # Only human subjects and exact grants enter the database seed. Passwords stay in private fixture files.
    main_site = (guid(), guid())
    outside_site = (guid(), guid())
    accounts = {}
    statements = ["BEGIN;"]
    for tenant, facility in (main_site, outside_site):
        statements.append(f"INSERT INTO dc.facility (tenant_id,facility_id) VALUES ({literal(tenant)},{literal(facility)});")
    for role, scopes in roles.items():
        subject, password = guid(), secrets.token_hex(24)
        username = "studio-reference-" + role
        bootstrap.write(work / f"{role}-password", password + "\n")
        realm["users"].append(dict(id=subject, username=username, enabled=True,
                                   firstName="Synthetic Studio", lastName=role.title(),
                                   email=f"{username}@device-connect.invalid", emailVerified=True,
                                   credentials=[dict(type="password", value=password, temporary=False)]))
        accounts[role] = dict(username=username, actorId=subject, scopes=scopes)
        tenant, facility = outside_site if role == "outside" else main_site
        scope_sql = "ARRAY[" + ",".join(map(literal, scopes)) + "]"
        statements.append(f"""
INSERT INTO dc.control_principal (tenant_id,facility_id,issuer,subject,actor_id,actor_kind,allowed_scopes)
VALUES ({literal(tenant)},{literal(facility)},{literal(bootstrap.ISSUER)},{literal(subject)},{literal(subject)},'HUMAN',{scope_sql});""")

    tenant, facility = map(literal, main_site)
    lock_bytes = json.dumps(dict(profileId="dc.profile.studio-browser-reference", transport="TCP_LOOPBACK",
                                 certification="SIMULATOR_ONLY", parser=approved), sort_keys=True, separators=(",", ":")).encode()
    profile_hash = sha256(lock_bytes)
    bootstrap.write(work / "reference-lock.json", lock_bytes)
    profile, package_manifest, package_archive, signer = map(literal, (profile_hash, manifest, archive, signer_hash))
    statements.append(f"""
INSERT INTO dc.profile_lock (tenant_id,facility_id,profile_lock,plugin_id,package_version,manifest_sha256,
    parser_package_sha256,mapping_version,context_issuer)
VALUES ({tenant},{facility},{profile},'dc.parser.sim-capture','2.0.0',{package_manifest},{package_archive},'2.0.0','urn:dc:demo:order');
INSERT INTO dc.capture_parse_profile (tenant_id,facility_id,profile_lock,plugin_id,package_version,parser_manifest_sha256,
    parser_package_sha256,mapping_version,context_issuer)
VALUES ({tenant},{facility},{profile},'dc.parser.sim-capture','2.0.0',{package_manifest},{package_archive},'2.0.0','urn:dc:demo:order');
INSERT INTO dc.studio_signer_grant (tenant_id,facility_id,signer_sha256,starts_at,expires_at)
VALUES ({tenant},{facility},{signer},clock_timestamp()-interval '1 minute',clock_timestamp()+interval '4 hours');
COMMIT;""")
    bootstrap.write(work / "seed.sql", "\n".join(statements) + "\n")

    evidence = (f"DC2|MODE=UNSOLICITED|MID=STUDIO-BROWSER-01|CMD=-|SESS={guid()}|CTX={guid()}|ISS={guid()}|REV=1"
                f"|CORR={sha256(b'dc-studio-browser-correlation')}|STATUS=FINAL|R=15.0|L=16.000\n").encode("ascii")
    bootstrap.write(work / "approved-fixtures.txt", sha256(evidence) + "\n")
    observations = [
        dict(position=1, code="reference.right", sourceField="R", laterality="RIGHT", valueOriginal="15.0",
             valueDecimal="15.0", decimalScale=1, unitOriginal=None),
        dict(position=2, code="reference.left", sourceField="L", laterality="LEFT", valueOriginal="16.000",
             valueDecimal="16.000", decimalScale=3, unitOriginal=None),
    ]
    bootstrap.write_json(work / "fixture.json", dict(tenantId=main_site[0], facilityId=main_site[1],
        profileId="dc.profile.studio-browser-result", referenceProfileLockSha256=profile_hash, signerSha256=signer_hash,
        accounts=accounts, fixtures=[dict(fixtureId=guid(), evidenceBase64=b64encode(evidence).decode("ascii"),
            evidenceSha256=sha256(evidence), expectedDisposition="REFERENCE_PARSED", expectedObservations=observations)]))

    staged = realm_file.with_name(".studio-reference-realm.json")
    bootstrap.write_json(staged, realm, 0o444)
    staged.replace(realm_file)
    print("Prepared the disposable Studio browser identities and publication signer.")


if __name__ == "__main__":
    main()
