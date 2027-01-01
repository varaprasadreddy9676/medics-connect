"""Provision separate, short-lived synthetic credentials for the optional recovery plane."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import DEV, authority, certificate_digest, client, export_pfx, key, leaf, openssl, write, write_env, write_json

REALM = "device-connect-recovery"
ISSUER = "https://localhost:8543/realms/" + REALM
AUDIENCE = "device-connect-recovery"
USER_SCOPES = ["recovery:request", "recovery:approve", "recovery:read"]
IMPORT_SCOPES = ["recovery:import", "recovery:read"]


def realm(users, client_secret):
    scopes = [dict(name=name, protocol="openid-connect", attributes={"include.in.token.scope": "true"})
              for name in dict.fromkeys(USER_SCOPES + IMPORT_SCOPES)]
    scopes.extend([
        dict(name="dc-audience", protocol="openid-connect", attributes={"include.in.token.scope": "false"},
             protocolMappers=[dict(name="recovery API", protocol="openid-connect",
                                   protocolMapper="oidc-audience-mapper",
                                   config={"included.custom.audience": AUDIENCE, "access.token.claim": "true"})]),
        dict(name="dc-subject", protocol="openid-connect", attributes={"include.in.token.scope": "false"},
             protocolMappers=[dict(name="authenticated subject", protocol="openid-connect",
                                   protocolMapper="oidc-sub-mapper", config={"access.token.claim": "true"})])
    ])
    return dict(realm=REALM, enabled=True, sslRequired="all", registrationAllowed=False,
                rememberMe=False, accessTokenLifespan=300, oauth2DeviceCodeLifespan=600,
                oauth2DevicePollingInterval=5, clientScopes=scopes, users=users,
                clients=[client("dc-recovery-operators", USER_SCOPES),
                         client("dc-recovery-import", IMPORT_SCOPES, client_secret)])


def create(work):
    service = work / "service"
    fixture = work / "synthetic-source"
    service.mkdir()
    fixture.mkdir()
    now = dt.datetime.now(dt.UTC)

    tls = DEV / "pki/tls-ca"
    tls_server = leaf(work / "recovery-server", "recovery API",
                      (tls.with_suffix(".key"), tls.with_suffix(".pem")), "serverAuth", ["localhost", "recovery"])
    pfx_password = secrets.token_hex(24)
    write(work / "pfx-password", pfx_password + "\n")
    export_pfx(tls_server, service / "server.pfx", work / "pfx-password")
    shutil.copyfile(tls.with_suffix(".pem"), service / "tls-ca.pem")

    signer = authority(fixture / "assignment-signer", "historic assignment signer", "signing")
    exporter = authority(fixture / "export-signer", "historic export signer", "signing")
    signer_sha = certificate_digest(signer[1], fixture / "assignment-signer.der")
    exporter_sha = certificate_digest(exporter[1], fixture / "export-signer.der")

    recipient = service / "recipient.key.pem"
    key(recipient)
    openssl("pkey", "-in", recipient, "-pubout", "-out", fixture / "recipient.pub.pem")
    openssl("pkey", "-pubin", "-in", fixture / "recipient.pub.pem", "-outform", "DER", "-out", fixture / "recipient.der")
    quarantine_private = fixture / "quarantine-archive.key.pem"
    key(quarantine_private)
    openssl("pkey", "-in", quarantine_private, "-pubout", "-out", service / "quarantine.pub.pem")
    recipient_sha = hashlib.sha256((fixture / "recipient.der").read_bytes()).hexdigest()

    site = {name: str(uuid.uuid4()) for name in ["tenant", "facility", "origin", "gateway", "assignment", "device",
            "newGateway", "newAssignment", "requester", "reviewer"]}
    site.update(profileLockSha256=secrets.token_hex(32), isolationEvidenceSha256=secrets.token_hex(32),
                previousGatewayFingerprint=secrets.token_hex(32), newGatewayFingerprint=secrets.token_hex(32))
    original = dict(syntheticOnly=True, tenantId=site["tenant"], gatewayId=site["gateway"],
                    assignmentId=site["assignment"], generation=1, deviceId=site["device"],
                    profileLockSha256=site["profileLockSha256"], gatewayCertificateSha256=site["previousGatewayFingerprint"],
                    notBeforeUtc=(now - dt.timedelta(hours=1)).isoformat(), expiresAtUtc=(now + dt.timedelta(hours=1)).isoformat(),
                    cloudOrigin="https://localhost:8443/", tcpPort=5077, serial=None)
    write_json(fixture / "original-assignment.json", original)
    openssl("cms", "-sign", "-binary", "-in", fixture / "original-assignment.json", "-signer", signer[1],
            "-inkey", signer[0], "-md", "sha256", "-outform", "DER", "-out", fixture / "original-assignment.p7s")

    users = []
    for role in ("requester", "reviewer"):
        username, password = "recovery-" + role, secrets.token_hex(16)
        users.append(dict(id=site[role], username=username, enabled=True, firstName="Synthetic", lastName=role.title(),
                          email=username + "@device-connect.invalid", emailVerified=True,
                          credentials=[dict(type="password", value=password, temporary=False)]))
        write(work / (username + "-password"), password + "\n")

    import_secret, db_secret = secrets.token_hex(32), secrets.token_hex(24)
    write(work / "import-client-secret", import_secret)
    write_json(work / "recovery-realm.json", realm(users, import_secret), 0o444)
    write(work / "role.sql", f"""DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dc_recovery') THEN
        CREATE ROLE dc_recovery NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dc_recovery_login') THEN
        CREATE ROLE dc_recovery_login LOGIN NOBYPASSRLS PASSWORD '{db_secret}';
    END IF;
END $$;
GRANT dc_recovery TO dc_recovery_login;
GRANT CONNECT ON DATABASE device_connect TO dc_recovery;
""")
    write_env(work / "service.env", dict(
        DC_RECOVERY_DATABASE=f"Host=postgres;Database=device_connect;Username=dc_recovery_login;Password={db_secret};SSL Mode=Disable",
        DC_RECOVERY_BIND_ADDRESS="0.0.0.0", DC_RECOVERY_PORT=8446,
        DC_RECOVERY_PFX="/configuration/server.pfx", DC_RECOVERY_PFX_PASSWORD=pfx_password,
        DC_RECOVERY_OIDC_AUTHORITY=ISSUER, DC_RECOVERY_OIDC_AUDIENCE=AUDIENCE,
        DC_RECOVERY_OIDC_CA="/configuration/tls-ca.pem", DC_RECOVERY_OIDC_BACKCHANNEL_HOST="keycloak",
        DC_RECOVERY_RECIPIENT_KEY_ID="recovery-reference-recipient", DC_RECOVERY_RECIPIENT_PRIVATE_PEM="/configuration/recipient.key.pem",
        DC_RECOVERY_QUARANTINE_KEY_ID="recovery-reference-quarantine", DC_RECOVERY_QUARANTINE_PUBLIC_PEM="/configuration/quarantine.pub.pem"))
    site.update(issuer=ISSUER, recipientKeyId="recovery-reference-recipient", recipientPublicKeySha256=recipient_sha,
                originalAssignmentSha256=hashlib.sha256((fixture / "original-assignment.json").read_bytes()).hexdigest(),
                assignmentSignerSha256=signer_sha, exportSignerSha256=exporter_sha,
                assignmentVerifiedAtUtc=dt.datetime.now(dt.UTC).isoformat(),
                trustExpiresAtUtc=(now + dt.timedelta(days=5)).isoformat())
    write_json(work / "fixture.json", site)


def main():
    os.umask(0o077)
    directory = DEV / "recovery"
    if directory.is_dir() and not directory.is_symlink() and (directory / "fixture.json").is_file():
        print("Synthetic recovery configuration already exists.")
        return
    if not (DEV / ".bootstrap-complete").is_file() or directory.exists() or directory.is_symlink():
        raise SystemExit("Initialize a fresh synthetic reference first.")
    with tempfile.TemporaryDirectory(prefix="recovery-setup-", dir=DEV) as scratch:
        stage = Path(scratch) / "configured"
        stage.mkdir()
        create(stage)
        stage.rename(directory)
    print("Opt-in synthetic recovery configuration generated.")


if __name__ == "__main__":
    main()
