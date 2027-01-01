"""Generate disposable signing and approved V2 reference fixtures before Keycloak starts."""
import datetime as dt
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bootstrap

DEV = Path(".dev")
WORK = DEV / "capture"
PACKAGE = DEV / "capture-parser"
os.umask(0o077)


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def cert(name):
    folder = WORK / name
    folder.mkdir(mode=0o700)
    openssl("req", "-new", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "2",
            "-subj", f"/CN=Device Connect synthetic {name}", "-addext", "keyUsage=critical,digitalSignature",
            "-keyout", folder / "signer.key", "-out", folder / "signer.pem")
    openssl("x509", "-in", folder / "signer.pem", "-outform", "DER", "-out", folder / "signer.cer")
    return folder


def sign(source, target, certificate, key):
    openssl("cms", "-sign", "-binary", "-in", source, "-signer", certificate, "-inkey", key,
            "-md", "sha256", "-outform", "DER", "-out", target)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


if not (DEV / ".bootstrap-complete").is_file() or WORK.exists():
    raise SystemExit("Use a fresh synthetic reference workspace and complete base bootstrap first.")
approval = json.loads((PACKAGE / "approval.json").read_text())
if approval["pluginId"] != "dc.parser.sim-capture" or approval["mappingVersion"] != "2.0.0" or         approval["packageSha256"] != digest(PACKAGE / "input/reference.dcplugin"):
    raise SystemExit("The independently staged V2 reference parser package does not match its approval fixture.")
fixture = json.loads((DEV / "fixture.json").read_text())
base_site, = (site for site in fixture["sites"] if site["label"] == "a")
site = {**base_site, "assignmentId": str(uuid.uuid4()), "deviceId": str(uuid.uuid4())}
WORK.mkdir(mode=0o700)
capture_signer = cert("commands")
freshness = cert("freshness")
assignment_authority = cert("ownership")
edge = WORK / "edge"
edge.mkdir(mode=0o700)
port = 5078
now = dt.datetime.now(dt.UTC)
active_from = (now - dt.timedelta(minutes=1)).isoformat()
active_until = (now + dt.timedelta(hours=4)).isoformat()

for name in ("gateway-client.pfx", "cloud-root.cer", "assignment-authority.cer"):
    shutil.copyfile(DEV / "edge/a" / name, edge / name)
shutil.copyfile(capture_signer / "signer.cer", edge / "capture-command-authority.cer")
shutil.copyfile(freshness / "signer.cer", edge / "ownership-freshness-authority.cer")
shutil.copyfile(assignment_authority / "signer.cer", edge / "ownership-assignment-authority.cer")

profile = edge / "profile-lock.json"
bootstrap.write_json(profile, dict(lockVersion=2, profileId="dc.sim.capture.v2",
    certification="SIMULATOR_ONLY", transport="tcp-capture-v2", parser=approval,
    contextIssuer="urn:dc:demo:order", capabilities=["REFERENCE_ACQUIRE","REFERENCE_RECEIVE"]))
profile_hash = digest(profile)
base_signer = DEV / "pki/assignment-authority"
sign(profile, edge / "profile-lock.p7s", base_signer.with_suffix(".pem"), base_signer.with_suffix(".key"))
assignment = edge / "assignment.json"
bootstrap.write_json(assignment, dict(syntheticOnly=True, tenantId=site["tenantId"], gatewayId=site["gatewayId"],
    deviceId=site["deviceId"], assignmentId=site["assignmentId"], generation=1, profileLockSha256=profile_hash,
    cloudOrigin="https://localhost:8443/", notBeforeUtc=active_from, expiresAtUtc=active_until,
    gatewayCertificateSha256=site["certificateSha256"], tcpPort=port, serial=None))
sign(assignment, edge / "assignment.p7s", base_signer.with_suffix(".pem"), base_signer.with_suffix(".key"))

grant = edge / "ownership-grant.json"
fingerprint = hashlib.sha256(f"dc.synthetic.tcp.loopback.v1:{port}".encode("ascii")).hexdigest()
bootstrap.write_json(grant, dict(schemaVersion="2.0", grantId=str(uuid.uuid4()), scope=dict(
    tenantId=site["tenantId"], facilityId=site["facilityId"], gatewayId=site["gatewayId"],
    deviceId=site["deviceId"], physicalFingerprint=fingerprint, gatewayCertificateSha256=site["certificateSha256"]),
    assignmentId=site["assignmentId"], generation=1, profileLockSha256=profile_hash, trustEpoch=1,
    activatesAtUtc=active_from, expiresAtUtc=active_until, offlineReceiveSeconds=60,
    capabilities=7, offlineDurableAcknowledgements=False, syntheticOnly=True))
sign(grant, edge / "ownership-grant.p7s", assignment_authority / "signer.pem", assignment_authority / "signer.key")
bootstrap.write_json(edge / "ownership-v2.json", dict(schemaVersion="2.0", facilityId=site["facilityId"]))
bootstrap.write_json(WORK / "fixture.json", dict(site=site, port=port, profileLockSha256=profile_hash,
    grantSha256=digest(grant), activeFrom=active_from, activeUntil=active_until, approval=approval))

realm_file = DEV / "auth/device-connect-realm.json"
previous = json.loads(realm_file.read_text())
bootstrap.HUMAN_SCOPES.append("capture:request")
updated = bootstrap.realm(previous["users"], (DEV / "auth/context-client-secret").read_text().strip(),
    (DEV / "consumer/configuration/client-secret").read_text().strip())
staged_realm = realm_file.with_name(".capture-realm.json")
bootstrap.write_json(staged_realm, updated, 0o444)
staged_realm.replace(realm_file)
worker_password = secrets.token_hex(32)
worker_env = WORK.parent / "capture-parser/worker.env"
bootstrap.write_env(worker_env, {
    "DC_CAPTURE_WORKER_TENANT_ID": site["tenantId"],
    "DC_CAPTURE_WORKER_FACILITY_ID": site["facilityId"],
    "DC_CAPTURE_WORKER_ACTOR_ID": str(uuid.uuid4()),
    "DC_CAPTURE_WORKER_POSTGRES": (
        f"Host=postgres;Database=device_connect;Username=dc_capture_worker_login;"
        f"Password={worker_password};SSL Mode=Disable"
    ),
    "DC_CAPTURE_WORKER_PARSERS_FILE": "/ipc/runtime/deployments.json",
})
roles_file = DEV / "postgres/00-roles.sql"
pending_roles = roles_file.with_name(".capture-roles.sql")
bootstrap.write(pending_roles, roles_file.read_text() +
    f"CREATE ROLE dc_capture_worker_login LOGIN NOBYPASSRLS PASSWORD '{worker_password}';\n" +
    "GRANT CONNECT ON DATABASE device_connect TO dc_capture_worker_login;\n", 0o444)
pending_roles.replace(roles_file)
print("Prepared isolated synthetic V2 gateway, role signers and parser lock.")
