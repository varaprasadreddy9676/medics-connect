"""Provision an isolated direct V2 receiver and destination in the live synthetic HIS fixture."""
import atexit
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import uuid
import shutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bootstrap
from bootstrap import CONTEXT_SCOPES, DEV, ISSUER
from local_http import CONTROL, request, service_token, wait_for_idp


ROOT = Path(__file__).resolve().parents[2]
WORK = DEV / "capture/direct"
STAGING = DEV / "capture" / (".direct-stage-" + uuid.uuid4().hex)
CONTEXT_ISSUER = "urn:dc:demo:order"


def discard_staging():
    if STAGING.exists():
        shutil.rmtree(STAGING)


atexit.register(discard_staging)


def guid(value):
    return "'" + str(uuid.UUID(value)) + "'"


def sql_literal(value):
    return "'" + value.replace("'", "''") + "'"


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def write_file(path, content, mode=0o600):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as output:
        output.write(content if isinstance(content, bytes) else content.encode())
    path.chmod(mode)


def direct_application_signer(folder):
    private = folder / "application-signer.key"
    certificate = folder / "application-signer.pem"
    der = folder / "application-signer.cer"
    password = folder / "application-signer.password"
    pfx = folder / "application-signer.pfx"
    write_file(password, secrets.token_urlsafe(32) + "\n")
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", private)
    openssl("req", "-new", "-x509", "-key", private, "-sha256", "-days", "2",
            "-subj", "/CN=Device Connect synthetic direct application signer",
            "-addext", "basicConstraints=critical,CA:FALSE",
            "-addext", "keyUsage=critical,digitalSignature", "-out", certificate)
    openssl("x509", "-in", certificate, "-outform", "DER", "-out", der)
    description = subprocess.check_output(["openssl", "x509", "-in", certificate, "-noout", "-text"], text=True)
    if "id-ecPublicKey" not in description or "prime256v1" not in description or "CA:FALSE" not in description or \
            "Digital Signature" not in description or "X509v3 Extended Key Usage" in description:
        raise RuntimeError("The direct application signer certificate does not meet the fixture constraints.")
    openssl("pkcs12", "-export", "-inkey", private, "-in", certificate, "-out", pfx,
            "-passout", "file:" + str(password))
    private.unlink()
    certificate.unlink()
    return der, pfx, password


if not (DEV / ".bootstrap-complete").is_file() or not (DEV / "capture/fixture.json").is_file() or \
        not (DEV / "consumer/configuration/consumer.json").is_file() or WORK.exists():
    raise SystemExit("Prepare a fresh base, V2 capture and HIS browser fixture before direct provisioning.")
if os.environ.get("COMPOSE_PROJECT_NAME") != "device-connect-capture-smoke" or \
        os.environ.get("DC_HIS_CAPTURE_DIRECT_FIXTURE") != "1":
    raise SystemExit("Opt in with DC_HIS_CAPTURE_DIRECT_FIXTURE=1 in the disposable capture smoke project.")

capture_fixture = json.loads((DEV / "capture/fixture.json").read_text())
site = capture_fixture["site"]
base = json.loads((DEV / "fixture.json").read_text())
base_config = json.loads((DEV / "consumer/configuration/consumer.json").read_text())
if base_config.get("keycloakClientId") != "dc-consumer-demo" or base_config.get("bindPort") != 8555:
    raise SystemExit("The approved synthetic destination client or private receiver endpoint differs from the fixture.")

STAGING.mkdir(mode=0o700)
consumer = STAGING / "consumer"
dispatcher = STAGING / "dispatcher"
state = STAGING / "state"
operator = STAGING / "operator"
for folder in (consumer, dispatcher, state, operator):
    folder.mkdir(mode=0o700)

route_id = str(uuid.uuid4())
destination_id = str(uuid.uuid4())
issuance_id = str(uuid.uuid4())
external_identifier = "TEST-DIRECT-" + uuid.uuid4().hex[:16].upper()
route_key_id = "dc-capture-direct-v2"
route_key = secrets.token_bytes(48)
write_file(consumer / "webhook.key", route_key)
write_file(dispatcher / "webhook.key", route_key)

signer_der, signer_pfx, signer_password = direct_application_signer(consumer)
signer_digest = hashlib.sha256(signer_der.read_bytes()).hexdigest()

wait_for_idp()
context_token, context_claims = service_token("dc-context-demo", DEV / "auth/context-client-secret", CONTEXT_SCOPES)
issued = request(
    CONTROL + f"/api/v2/contexts?facilityId={site['facilityId']}",
    body={
        "schemaVersion": "2.0",
        "sourceVersion": "1",
        "sourceEvidenceSha256": hashlib.sha256(issuance_id.encode("ascii")).hexdigest(),
        "issuer": CONTEXT_ISSUER,
        "identifierType": "ORDER",
        "externalIdentifier": external_identifier,
        "issuanceId": issuance_id,
        "subjectRef": None,
    },
    token=context_token,
    key=str(uuid.uuid4()),
)
context_id = str(uuid.UUID(issued["contextId"]))
correlation_sha256 = issued.get("correlationSha256")
if issued.get("issuanceId") != issuance_id or issued.get("contextVersion") != 1 or issued.get("state") != "ACTIVE" or \
        not isinstance(correlation_sha256, str) or len(correlation_sha256) != 64 or \
        any(character not in "0123456789abcdef" for character in correlation_sha256):
    raise RuntimeError("The configured direct receiver context issuance did not become active.")

operator_ca = DEV / "pki/tls-ca"
operator_authority = bootstrap.authority(operator / "operator-ca", "direct capture operator CA")
operator_pair = bootstrap.leaf(operator / "operator-peer", "direct capture operator", operator_authority, "clientAuth")
operator_pin = bootstrap.certificate_digest(operator_pair[1], operator / "operator.cer")
openssl("x509", "-in", operator_authority[1], "-outform", "DER", "-out", consumer / "operator-ca.cer")
operator_password = secrets.token_urlsafe(32)
write_file(operator / "operator.password", operator_password + "\n")
bootstrap.export_pfx(operator_pair, operator / "operator.pfx", operator / "operator.password")
write_file(operator / "server-ca.pem", operator_ca.with_suffix(".pem").read_bytes())
openssl("x509", "-in", operator_ca.with_suffix(".pem"), "-outform", "DER", "-out", operator / "server-ca.cer")

consumer_config = dict(base_config)
consumer_config.update(
    serverPfxPath="/configuration/server.pfx",
    cloudRootPath="/configuration/tls-ca.pem",
    keycloakRootPath="/configuration/tls-ca.pem",
    keycloakSecretPath="/configuration/client-secret",
    databasePath="/direct-state/consumer.sqlite",
    keys=[dict(keyId=route_key_id, keyPath="/capture-direct/webhook.key")],
    workspace=dict(
        origin="https://localhost:8457/",
        operatorCaPath="/capture-direct/operator-ca.cer",
        operatorCertificateSha256=operator_pin,
        contextId=context_id,
        contextVersion=issued["contextVersion"],
        externalIdentifier=external_identifier,
        expiresAtUtc=(dt.datetime.now(dt.UTC) + dt.timedelta(hours=2)).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    ),
    capture=dict(
        tenantId=site["tenantId"], facilityId=site["facilityId"], routeId=route_id,
        destinationId=destination_id, issuanceId=issuance_id, issuer=CONTEXT_ISSUER,
        webhookKeyId=route_key_id, applicationSignerPfxPath="/capture-direct/application-signer.pfx",
        applicationSignerSha256=signer_digest,
    ),
)
write_file(consumer / "consumer.json", json.dumps(consumer_config, separators=(",", ":")) + "\n")

route_config = [dict(
    tenantId=site["tenantId"], facilityId=site["facilityId"], destinationId=destination_id,
    captureDirectRouteId=route_id, origin="https://consumer:8555/", approvedIp="172.29.231.3",
    keyId=route_key_id, keyPath="/capture-direct/webhook.key", rootPath="/configuration/tls-ca.pem",
)]
write_file(dispatcher / "routes.json", json.dumps(route_config, separators=(",", ":")) + "\n")

_, consumer_claims = service_token("dc-consumer-demo", DEV / "consumer/configuration/client-secret", bootstrap.CONSUMER_SCOPES)
insert_sql = f"""BEGIN;
INSERT INTO dc.worker_scope_grant (worker_name,tenant_id,facility_id)
VALUES ('dc_dispatcher_login',{guid(site['tenantId'])},{guid(site['facilityId'])})
ON CONFLICT DO NOTHING;
UPDATE dc.destination SET enabled=false
WHERE tenant_id={guid(site['tenantId'])} AND facility_id={guid(site['facilityId'])}
    AND destination_id={guid(base['destinationId'])};
INSERT INTO dc.destination
    (tenant_id,facility_id,destination_id,enabled,idempotent,approved_origin,key_id,capture_transport)
VALUES ({guid(site['tenantId'])},{guid(site['facilityId'])},{guid(destination_id)},true,true,
    'https://consumer:8555/',{sql_literal(route_key_id)},'DIRECT');
INSERT INTO dc.capture_direct_route
    (tenant_id,facility_id,route_id,destination_id,application_signer_certificate,application_signer_sha256,enabled)
VALUES ({guid(site['tenantId'])},{guid(site['facilityId'])},{guid(route_id)},{guid(destination_id)},
    decode('{signer_der.read_bytes().hex()}','hex'),'{signer_digest}',true);
DO $$
DECLARE updated integer;
BEGIN
    UPDATE dc.control_principal SET destination_id={guid(destination_id)}
    WHERE issuer={sql_literal(ISSUER)} AND subject={sql_literal(consumer_claims['sub'])}
        AND tenant_id={guid(site['tenantId'])} AND facility_id={guid(site['facilityId'])}
        AND actor_kind='DESTINATION_CLIENT' AND allowed_scopes @> ARRAY['results:read','receipts:write'];
    GET DIAGNOSTICS updated = ROW_COUNT;
    IF updated <> 1 THEN RAISE EXCEPTION 'The exact synthetic receiving OAuth client grant is unavailable'; END IF;
END $$;
COMMIT;
"""
compose = [str(ROOT / "ops/compose.sh"), "-f", "compose.yaml", "-f", "ops/compose.capture.yaml",
           "-f", "ops/compose.capture-parser.yaml", "-f", "ops/compose.web.yaml", "-f", "ops/compose.his-capture.yaml"]
subprocess.run([*compose, "exec", "-T", "postgres", "psql", "--no-psqlrc", "-q", "-v", "ON_ERROR_STOP=1",
                "-U", "dc_migrator", "-d", "device_connect"], input=insert_sql, text=True, check=True)
write_file(STAGING / "fixture.json", json.dumps(dict(
    schemaVersion="1.0", tenantId=site["tenantId"], facilityId=site["facilityId"], routeId=route_id,
    destinationId=destination_id, contextId=context_id, contextVersion=issued["contextVersion"],
    correlationSha256=correlation_sha256, issuanceId=issuance_id, issuer=CONTEXT_ISSUER,
    externalIdentifier=external_identifier,
    signerCertificateSha256=signer_digest, operatorCertificateSha256=operator_pin,
    consumerSubject=consumer_claims["sub"], contextSubject=context_claims["sub"]), separators=(",", ":")) + "\n")
write_file(consumer / "runtime.env", "DC_CAPTURE_RECEIPT_PFX_PASSWORD=" + signer_password.read_text().strip() + "\n")
for private_file in (operator_authority[0], operator_authority[1], operator_pair[0], operator_pair[1]):
    private_file.unlink(missing_ok=True)
STAGING.rename(WORK)
print("Provisioned the synthetic direct destination, pinned application signer, context issuance, operator certificate, and separate route key.")
