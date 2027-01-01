"""Generate an isolated synthetic relay site, credentials and exact publication seed."""

import datetime
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import uuid
from pathlib import Path

os.umask(0o077)
repo = Path(__file__).resolve().parents[2]
root = Path(sys.argv[1]).resolve(strict=True)
if not root.is_dir() or set(root.iterdir()) or not root.name.startswith("dc-relay-reference."):
    raise SystemExit("Use the disposable relay reference launcher.")

pki, cloud, relay, target, operator, relay_state, target_state = [
    root / name for name in ("pki", "cloud", "relay", "target", "operator", "relay-state", "target-state")
]
for directory in (pki, cloud, relay, target, operator, relay_state, target_state):
    directory.mkdir(mode=0o700)


def openssl(*args, content=None):
    return subprocess.run(
        ["openssl", *map(str, args)], input=content, check=True,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout


def authority(name):
    key, certificate = pki / f"{name}.key", pki / f"{name}.pem"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "2",
            "-subj", f"/CN=Device Connect synthetic {name}", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", key, "-out", certificate)
    return key, certificate


def identity(name, issuer=None, *, server=None, client=False):
    leaf_key, certificate = pki / f"{name}.key", pki / f"{name}.pem"
    additions = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature"]
    if server:
        additions.extend(("extendedKeyUsage=serverAuth", f"subjectAltName=DNS:{server}"))
    if client:
        additions.append("extendedKeyUsage=clientAuth")
    subject = f"/CN=Device Connect synthetic {name}"
    if issuer:
        csr, extensions = pki / f"{name}.csr", pki / f"{name}.ext"
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", subject, "-keyout", leaf_key, "-out", csr)
        extensions.write_text("\n".join(additions) + "\n")
        openssl("x509", "-req", "-in", csr, "-CA", issuer[1], "-CAkey", issuer[0], "-CAcreateserial",
                "-sha256", "-days", "1", "-extfile", extensions, "-out", certificate)
    else:
        addext = [part for extension in additions for part in ("-addext", extension)]
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "1",
                "-subj", subject, *addext, "-keyout", leaf_key, "-out", certificate)
    return leaf_key, certificate


def export(destination, name, pair):
    password = destination / f"{name}.password"
    password.write_text(secrets.token_hex(24) + "\n")
    openssl("pkcs12", "-export", "-inkey", pair[0], "-in", pair[1], "-out", destination / f"{name}.pfx",
            "-passout", f"file:{password}")
    return password.read_text().strip()


def sha(value):
    return hashlib.sha256(value).hexdigest()


def cert_der(certificate):
    return openssl("x509", "-in", certificate, "-outform", "DER")


def public_key_sha(certificate):
    pem = openssl("x509", "-in", certificate, "-pubkey", "-noout")
    return sha(openssl("pkey", "-pubin", "-outform", "DER", content=pem))


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()


def utc(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


cloud_ca = authority("cloud-ca")
target_ca = authority("target-ca")
cloud_server = identity("cloud-server", cloud_ca, server="relay-fixture-cloud")
cloud_client = identity("cloud-relay-client", cloud_ca, client=True)
target_server = identity("target-server", target_ca, server="relay-fixture-receiver")
target_client = identity("target-relay-client", target_ca, client=True)
operator_client = identity("target-operator-client", target_ca, client=True)
signer = identity("target-application-signing")
signer_pin = sha(cert_der(signer[1]))
target_server_pin = sha(cert_der(target_server[1]))

(cloud / "client-ca.cer").write_bytes(cert_der(cloud_ca[1]))
cloud_password = export(cloud, "server", cloud_server)
(relay / "cloud-ca.cer").write_bytes(cert_der(cloud_ca[1]))
(relay / "target-ca.cer").write_bytes(cert_der(target_ca[1]))
(target / "site-ca.cer").write_bytes(cert_der(target_ca[1]))
(operator / "site-ca.cer").write_bytes(cert_der(target_ca[1]))
export(relay, "cloud-client", cloud_client)
export(relay, "target-client", target_client)
export(target, "server", target_server)
export(target, "signer", signer)
export(operator, "operator", operator_client)
(relay / "inbox.key").write_bytes(secrets.token_bytes(32))

ids = {name: str(uuid.uuid4()) for name in (
    "tenant", "facility", "relay", "route", "destination", "event", "result", "target", "actor",
    "gateway", "device", "assignment", "context", "issuance", "session", "raw", "raw_receipt", "parse_attempt",
    "evaluation", "policy",
)}
digests = {name: digit * 64 for name, digit in (
    ("profile", "1"), ("manifest", "2"), ("package", "3"), ("correlation", "4"), ("grant", "5"), ("candidate", "6"),
)}
now = datetime.datetime.now(datetime.timezone.utc)
observed = utc(now)
expiry = utc(now + datetime.timedelta(minutes=45))
raw_digest = sha(bytes.fromhex("aa"))
representation = {
    "schemaVersion": "2.0", "resultId": ids["result"], "revision": 1, "recordType": "SYNTHETIC_CAPTURE",
    "context": {
        "contextId": ids["context"], "issuanceId": ids["issuance"], "revision": 1, "sourceRevision": "1",
        "sourceEvidenceSha256": digests["correlation"],
        "identifier": {"issuer": "urn:dc:demo:order", "type": "ORDER", "value": "TEST-RELAY-RECEIPT"}, "subject": None,
    },
    "panel": {"code": "REFERENCE_CAPTURE", "observations": [
        {"position": position, "sourceField": field, "laterality": side, "type": "DECIMAL", "valueOriginal": value,
         "valueDecimal": value, "decimalScale": scale, "unitOriginal": None, "unitProfileDeclared": None}
        for position, field, side, value, scale in [(1, "R", "RIGHT", "15.0", 1), (2, "L", "LEFT", "16.00", 2)]
    ]},
    "source": {
        "rawId": ids["raw"], "receiptId": ids["raw_receipt"], "messageId": "TEST-MID", "status": "FINAL",
        "mode": "UNSOLICITED", "commandId": None, "deviceSessionId": ids["session"], "gatewayId": ids["gateway"],
        "deviceId": ids["device"], "assignmentId": ids["assignment"], "assignmentGeneration": "1",
        "acquisitionSequence": "1", "payloadSha256": raw_digest, "profileLockSha256": digests["profile"],
        "parseAttemptId": ids["parse_attempt"], "parserPackageVersion": "2.0.0",
        "parserManifestSha256": digests["manifest"], "parserPackageSha256": digests["package"], "mappingVersion": "2.0.0",
        "candidateSha256": digests["candidate"], "deviceAssertedCapture": {"provenance": "UNAVAILABLE",
        "valueUtc": None, "precision": None}, "gatewayReceivedAtUtc": "2026-12-10T09:30:17.200Z", "cloudReceivedAtUtc": observed,
    },
    "decision": {"disposition": "TECHNICALLY_ELIGIBLE", "evaluationId": ids["evaluation"], "evidenceSha256": raw_digest,
                 "policyId": ids["policy"], "policyVersion": 1, "evaluatorId": ids["actor"],
                 "reasonCode": "VERIFIED_CONTEXT_POLICY", "evaluatedAtUtc": observed},
}
exact = encode(representation)
body_digest = sha(exact)
cloud_client_pin = sha(cert_der(cloud_client[1]))
target_client_pin = sha(cert_der(target_client[1]))
route = {key + "Id": ids[key] for key in ("tenant", "facility", "route", "relay", "destination")}
target_ip = "172.29.246.10"

(relay / "relay.json").write_bytes(encode({
    "schemaVersion": "2.0", "syntheticOnly": True, "binding": {**route, "version": 7},
    "cloudOrigin": "https://relay-fixture-cloud:8466/", "cloudCertificateSha256": cloud_client_pin,
    "targetEndpoint": "https://relay-fixture-receiver:8467/api/v2/reference-relay/transport", "targetAddress": target_ip,
    "targetServerSha256": target_server_pin, "targetCertificateSha256": target_client_pin,
    "grantExpiresAtUtc": expiry, "stateDirectory": "/data", "targetReceiptSignerSha256": signer_pin,
}))
(target / "receiver.json").write_bytes(encode({
    "schemaVersion": "2.0", "syntheticOnly": True, **route, "grantEpoch": "7",
    "eventId": ids["event"], "resultId": ids["result"], "representationSha256": body_digest,
    "relayCertificateSha256": target_client_pin, "operatorCertificateSha256": sha(cert_der(operator_client[1])),
    "targetSignerSha256": signer_pin, "relayCloudKeySha256": public_key_sha(cloud_client[1]),
    "stateDirectory": "/data", "listenAddress": target_ip, "port": 8467, "expiresAtUtc": expiry,
    "workspaceOrigin": "https://relay-fixture-receiver:8467/",
}))
(operator / "operator.json").write_bytes(encode({
    "schemaVersion": "2.0", "syntheticOnly": True, "eventId": ids["event"], "address": target_ip,
    "serverSha256": target_server_pin,
}))

pg_password, relay_password = secrets.token_hex(24), secrets.token_hex(24)
(root / "postgres.env").write_text(f"POSTGRES_DB=device_connect\nPOSTGRES_USER=fixture_admin\nPOSTGRES_PASSWORD={pg_password}\n")
(root / "cloud.env").write_text(
    "DC_RELAY_CLIENT_CA=/configuration/client-ca.cer\nDC_RELAY_SERVER_PFX=/configuration/server.pfx\n"
    f"DC_RELAY_SERVER_PASSWORD={cloud_password}\nDC_RELAY_BIND_ADDRESS=0.0.0.0\nDC_RELAY_PORT=8466\n"
    f"DC_RELAY_DATABASE=Host=relay-fixture-postgres;Database=device_connect;Username=fixture_relay;Password={relay_password}\n"
)

replacements = {
    **ids, **digests, "raw_digest": raw_digest, "gateway_cert": sha(uuid.UUID(ids["gateway"]).bytes),
    "fingerprint": cloud_client_pin, "target_cert": signer_pin, "body_digest": body_digest,
}
template = (repo / "tests/RelayApplication.Smoke/seed-site.sql").read_text()


def sql_value(match):
    name = match.group(1)
    if name == "body":
        return f"decode('{exact.hex()}','hex')"
    value = replacements[name]
    if not re.fullmatch("[0-9a-f-]+", value):
        raise ValueError("Unexpected fixture identifier.")
    return f"'{value}'"


seed = re.sub(r"@([a-z_]+)", sql_value, template)
migrations = repo / "src/DeviceConnect.Infrastructure.Postgres/Migrations"
migration_names = (
    "001_ingress.sql", "002_parse.sql", "003_review.sql", "005_issuance.sql", "006_artifacts.sql", "007_ownership.sql",
    "009_capture_commands.sql", "010_v2_parsing.sql", "012_capture_policy.sql", "014_canonical_capture.sql",
    "015_relay_handoff.sql", "017_relay_application_receipt.sql", "019_relay_receipt_skew.sql",
)
complete = ["".join(f"CREATE ROLE {role} NOLOGIN NOBYPASSRLS;\n" for role in
                    ("dc_ingress", "dc_control", "dc_worker", "dc_artifact_worker"))]
complete.extend((migrations / name).read_text() for name in migration_names)
complete.extend([f"CREATE ROLE fixture_relay LOGIN NOBYPASSRLS IN ROLE dc_relay PASSWORD '{relay_password}';", seed])
(root / "database.sql").write_text("\n".join(complete))
(root / "expected.json").write_bytes(encode({"eventId": ids["event"], "representationSha256": body_digest}))
shutil.rmtree(pki)
