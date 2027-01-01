"""Create opt-in enrollment credentials for the disposable Compose deployment."""

import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap import DEV, certificate_digest, client, export_pfx, leaf, write, write_env, write_json

REALM = "device-connect-enrollment"
ISSUER = "https://localhost:8543/realms/" + REALM
AUDIENCE = "device-connect-enrollment"
SMOKE_CLIENT = "dc-enrollment-smoke"
ISSUE = "enrollment:issue"
REVOKE = "enrollment:revoke"


def realm(users, smoke_secret):
    scopes = [dict(name=name, protocol="openid-connect", attributes={"include.in.token.scope": "true"})
              for name in (ISSUE, REVOKE)]
    scopes.extend([
        dict(name="dc-audience", protocol="openid-connect", attributes={"include.in.token.scope": "false"},
             protocolMappers=[dict(name="enrollment API", protocol="openid-connect",
                                   protocolMapper="oidc-audience-mapper",
                                   config={"included.custom.audience": AUDIENCE,
                                           "access.token.claim": "true", "id.token.claim": "false"})]),
        dict(name="dc-subject", protocol="openid-connect", attributes={"include.in.token.scope": "false"},
             protocolMappers=[dict(name="authenticated subject", protocol="openid-connect",
                                   protocolMapper="oidc-sub-mapper", config={"access.token.claim": "true"})]),
    ])
    return dict(realm=REALM, enabled=True, sslRequired="all", registrationAllowed=False, rememberMe=False,
                accessTokenLifespan=300, oauth2DeviceCodeLifespan=600, oauth2DevicePollingInterval=5,
                clientScopes=scopes, users=users,
                clients=[client("dc-enrollment-operators", [ISSUE]), client("dc-enrollment-security", [REVOKE]),
                         client(SMOKE_CLIENT, [ISSUE, REVOKE], smoke_secret)])


def generate(stage, site):
    service = stage / "service"
    service.mkdir()
    renewal = stage / "legacy-renewal"
    renewal.mkdir()
    pki = DEV / "pki"
    gateway_ca = pki / "gateway-ca.key", pki / "gateway-ca.pem"
    tls_ca = pki / "tls-ca.key", pki / "tls-ca.pem"

    # Separate server certificate. Only the disposable enrollment service receives the issuer PFX.
    server = leaf(stage / "server", "enrollment API", tls_ca, "serverAuth", ["localhost", "enrollment"])
    passwords = stage / "pfx-passwords"
    passwords.mkdir()
    tls_password, issuer_password = secrets.token_hex(24), secrets.token_hex(24)
    write(passwords / "tls", tls_password + "\n")
    write(passwords / "issuer", issuer_password + "\n")
    export_pfx(server, service / "server.pfx", passwords / "tls")
    export_pfx(gateway_ca, service / "gateway-issuer.pfx", passwords / "issuer")
    shutil.copyfile(tls_ca[1], service / "tls-ca.pem")
    for path in (server[0], server[1], passwords / "tls", passwords / "issuer"):
        path.unlink()
    passwords.rmdir()

    # Seed a separate V1 credential to renew. Existing simulator gateway A/B keys are never rotated here.
    legacy = leaf(renewal / "client", "enrollment renewal fixture", gateway_ca, "clientAuth")
    renewable_fingerprint = certificate_digest(legacy[1], renewal / "certificate.der")
    shutil.copyfile(gateway_ca[1], renewal / "gateway-ca.pem")
    fixture = dict(issuer=ISSUER, audience=AUDIENCE, smokeClientId=SMOKE_CLIENT,
                   tenantId=site["tenantId"], facilityId=site["facilityId"],
                   freshGatewayId=str(uuid.uuid4()), legacyGatewayId=str(uuid.uuid4()),
                   legacyFingerprint=renewable_fingerprint)
    users = []
    for role in ("operator", "security"):
        identifier, password = str(uuid.uuid4()), secrets.token_hex(16)
        username = "enrollment-" + role
        users.append(dict(id=identifier, username=username, enabled=True, firstName="Synthetic", lastName=role.title(),
                          email=username + "@device-connect.invalid", emailVerified=True,
                          credentials=[dict(type="password", value=password, temporary=False)]))
        fixture[role + "Id"] = identifier
        write(stage / (username + "-password"), password + "\n")

    smoke_secret, database_password = secrets.token_hex(32), secrets.token_hex(24)
    write(stage / "smoke-client-secret", smoke_secret)
    write_json(stage / "enrollment-realm.json", realm(users, smoke_secret), 0o444)
    write(stage / "role.sql", f"""DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dc_enrollment') THEN
        CREATE ROLE dc_enrollment NOLOGIN NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dc_enrollment_login') THEN
        CREATE ROLE dc_enrollment_login LOGIN NOBYPASSRLS PASSWORD '{database_password}';
    END IF;
    IF EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname IN ('dc_enrollment','dc_enrollment_login')
          AND (rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication)
    ) THEN
        RAISE EXCEPTION 'Unexpected enrollment role privileges';
    END IF;
END $$;
GRANT dc_enrollment TO dc_enrollment_login;
GRANT CONNECT ON DATABASE device_connect TO dc_enrollment;
""")
    write_env(stage / "service.env", dict(
        DC_ENROLLMENT_DATABASE=(
            f"Host=postgres;Database=device_connect;Username=dc_enrollment_login;Password={database_password};SSL Mode=Disable"
        ),
        DC_ENROLLMENT_BIND_ADDRESS="0.0.0.0", DC_ENROLLMENT_PORT=8447,
        DC_ENROLLMENT_TLS_PFX="/configuration/server.pfx", DC_ENROLLMENT_TLS_PASSWORD=tls_password,
        DC_ENROLLMENT_ISSUER_PFX="/configuration/gateway-issuer.pfx", DC_ENROLLMENT_ISSUER_PASSWORD=issuer_password,
        DC_ENROLLMENT_OIDC_AUTHORITY=ISSUER, DC_ENROLLMENT_OIDC_AUDIENCE=AUDIENCE,
        DC_ENROLLMENT_OIDC_CA="/configuration/tls-ca.pem", DC_ENROLLMENT_OIDC_BACKCHANNEL_HOST="keycloak"))
    write_json(stage / "fixture.json", fixture)


def main():
    os.umask(0o077)
    destination = DEV / "enrollment"
    if DEV.is_symlink() or not (DEV / ".bootstrap-complete").is_file() or destination.is_symlink():
        raise SystemExit("Initialize the private synthetic reference first.")
    if destination.is_dir() and (destination / "fixture.json").is_file():
        print("Synthetic enrollment configuration already exists.")
        return
    if destination.exists():
        raise SystemExit("Enrollment configuration directory already exists without a complete fixture.")

    fixture = json.loads((DEV / "fixture.json").read_text())
    site, = [site for site in fixture["sites"] if site["label"] == "a"]
    for name in ("tenantId", "facilityId"):
        uuid.UUID(site[name])
    with tempfile.TemporaryDirectory(prefix="enrollment-setup-", dir=DEV) as scratch:
        stage = Path(scratch) / "configured"
        stage.mkdir()
        generate(stage, site)
        stage.rename(destination)
    print("Private synthetic enrollment credentials and realm generated.")


if __name__ == "__main__":
    main()
