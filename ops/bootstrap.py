"""Provision a private, synthetic-only Device Connect reference environment."""
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parent.parent
DEV = ROOT / ".dev"
ISSUER = "https://localhost:8543/realms/device-connect"
AUDIENCE = "device-connect-control"
HUMAN_SCOPES = ["technical:review", "technical:approve", "technical:reprocess", "delivery:read", "delivery:retry"]
CONTEXT_SCOPES = ["context:write"]
CONSUMER_SCOPES = ["results:read", "receipts:write"]


def write(path, value, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(value, str):
        value = value.encode()
    with path.open("xb") as output:
        output.write(value)
    path.chmod(mode)


def write_json(path, value, mode=0o600):
    write(path, json.dumps(value, separators=(",", ":"), ensure_ascii=True) + "\n", mode)


def write_env(path, values):
    if any("\n" in str(value) or "\r" in str(value) for value in values.values()):
        raise ValueError("Invalid generated environment data.")
    write(path, "".join(f"{name}={value}\n" for name, value in values.items()))


def openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def key(path):
    openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", path)


def authority(path, name, purpose="ca"):
    private, cert = path.with_suffix(".key"), path.with_suffix(".pem")
    key(private)
    usage = "keyCertSign,cRLSign" if purpose == "ca" else "digitalSignature"
    constraint = "CA:TRUE,pathlen:0" if purpose == "ca" else "CA:FALSE"
    openssl("req", "-new", "-x509", "-key", private, "-days", "7", "-sha256",
            "-subj", f"/CN=Device Connect synthetic {name}", "-out", cert,
            "-addext", f"basicConstraints=critical,{constraint}",
            "-addext", f"keyUsage=critical,{usage}",
            "-addext", "subjectKeyIdentifier=hash")
    return private, cert


def leaf(path, name, issuer, purpose, dns=()):
    private, cert = path.with_suffix(".key"), path.with_suffix(".pem")
    key(private)
    csr, extensions = path.with_suffix(".csr"), path.with_suffix(".ext")
    openssl("req", "-new", "-key", private, "-subj", f"/CN=Device Connect synthetic {name}", "-out", csr)
    lines = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature",
             "subjectKeyIdentifier=hash", "authorityKeyIdentifier=keyid", f"extendedKeyUsage={purpose}"]
    if dns:
        lines.append("subjectAltName=" + ",".join(f"DNS:{host}" for host in dns) + ",IP:127.0.0.1")
    write(extensions, "\n".join(lines) + "\n")
    openssl("x509", "-req", "-in", csr, "-CA", issuer[1], "-CAkey", issuer[0],
            "-set_serial", "0x01" + secrets.token_hex(15), "-days", "6", "-sha256", "-extfile", extensions, "-out", cert)
    csr.unlink()
    extensions.unlink()
    return private, cert


def export_pfx(pair, path, password_path):
    openssl("pkcs12", "-export", "-inkey", pair[0], "-in", pair[1], "-out", path, "-passout", f"file:{password_path}")


def certificate_digest(cert, output):
    openssl("x509", "-in", cert, "-outform", "DER", "-out", output)
    return hashlib.sha256(output.read_bytes()).hexdigest()


def client(client_id, scopes, secret=None):
    public = secret is None
    result = dict(clientId=client_id, protocol="openid-connect", enabled=True, publicClient=public,
                  standardFlowEnabled=False, directAccessGrantsEnabled=False, serviceAccountsEnabled=not public,
                  fullScopeAllowed=False, defaultClientScopes=["dc-audience", "dc-subject", *scopes], optionalClientScopes=[],
                  attributes={"oauth2.device.authorization.grant.enabled": str(public).lower()})
    if secret is not None:
        result["secret"] = secret
    return result


def realm(users, context_secret, consumer_secret):
    scopes = [dict(name=name, protocol="openid-connect", attributes={"include.in.token.scope": "true"})
              for name in HUMAN_SCOPES + CONTEXT_SCOPES + CONSUMER_SCOPES]
    scopes.append(dict(name="dc-audience", protocol="openid-connect",
                       attributes={"include.in.token.scope": "false"},
                       protocolMappers=[dict(name="control API", protocol="openid-connect",
                                             protocolMapper="oidc-audience-mapper",
                                             config={"included.custom.audience": AUDIENCE,
                                                     "access.token.claim": "true", "id.token.claim": "false"})]))
    scopes.append(dict(name="dc-subject", protocol="openid-connect",
                       attributes={"include.in.token.scope": "false"},
                       protocolMappers=[dict(name="authenticated subject", protocol="openid-connect",
                                             protocolMapper="oidc-sub-mapper",
                                             config={"access.token.claim": "true"})]))
    return dict(realm="device-connect", enabled=True, sslRequired="all", registrationAllowed=False,
                rememberMe=False, accessTokenLifespan=300, oauth2DeviceCodeLifespan=600,
                oauth2DevicePollingInterval=5, clientScopes=scopes, users=users,
                clients=[client("dc-operator", HUMAN_SCOPES),
                         client("dc-context-demo", CONTEXT_SCOPES, context_secret),
                         client("dc-consumer-demo", CONSUMER_SCOPES, consumer_secret)])


def new_site(label):
    return dict(label=label, tenantId=str(uuid.uuid4()), facilityId=str(uuid.uuid4()),
                gatewayId=str(uuid.uuid4()), assignmentId=str(uuid.uuid4()), deviceId=str(uuid.uuid4()),
                operatorId=str(uuid.uuid4()))


def provision(work):
    now = dt.datetime.now(dt.UTC)
    for folder in ["pki", "postgres", "auth", "ingress", "control", "worker", "dispatcher",
                   "consumer/configuration", "consumer/data", "plugin/input", "edge/a", "edge/b", "edge-state"]:
        (work / folder).mkdir(parents=True, exist_ok=True)

    pki = work / "pki"
    cloud = authority(pki / "tls-ca", "TLS CA")
    gateways = authority(pki / "gateway-ca", "gateway CA")
    config = authority(pki / "assignment-authority", "assignment authority", "signing")
    publisher = authority(pki / "publisher-ca", "publisher CA")
    publisher_signer = leaf(pki / "publisher", "publisher", publisher, "codeSigning")
    pfx_password = secrets.token_hex(24)
    write(pki / "pfx-password", pfx_password + "\n")
    export_pfx(publisher_signer, pki / "publisher.pfx", pki / "pfx-password")
    shutil.copyfile(publisher[1], work / "plugin/input/publisher-ca.pem")
    publisher_fingerprint = certificate_digest(publisher_signer[1], pki / "publisher.der")
    write_json(work / "plugin/input/publisher-policy.json",
               dict(publisherId="synthetic-dev-publisher", authorityPath="/input/publisher-ca.pem",
                    signerCertificateSha256=publisher_fingerprint,
                    revocationSnapshotExpiresAt=(now + dt.timedelta(days=6)).isoformat(), revokedCertificateDigests=[]))
    write(work / "plugin/input/nonce", secrets.token_bytes(32))
    write(work / "plugin/manifest.env", "# Created by scripts/package-parser.sh.\n")

    sites = [new_site("a"), new_site("b")]
    for site in sites:
        edge = work / "edge" / site["label"]
        gateway = leaf(pki / f"gateway-{site['label']}", f"gateway {site['label']}", gateways, "clientAuth")
        site["certificateSha256"] = certificate_digest(gateway[1], edge / "gateway-client.der")
        export_pfx(gateway, edge / "gateway-client.pfx", pki / "pfx-password")
        (edge / "gateway-client.pfx").chmod(0o600)
        openssl("x509", "-in", config[1], "-outform", "DER", "-out", edge / "assignment-authority.cer")
        openssl("x509", "-in", cloud[1], "-outform", "DER", "-out", edge / "cloud-root.cer")

    for group, names in {"ingress": ["localhost", "ingress"], "control": ["localhost", "control"],
                         "consumer": ["consumer"], "auth": ["localhost", "keycloak"]}.items():
        server = leaf(pki / (group + "-server"), group, cloud, "serverAuth", names)
        if group == "auth":
            # Files individually bound read-only into the UID-1000 Keycloak image; the host parent is private.
            write(work / "auth/server.key", server[0].read_bytes(), 0o444)
            write(work / "auth/server.pem", server[1].read_bytes(), 0o444)
        else:
            destination = work / ("consumer/configuration" if group == "consumer" else group)
            export_pfx(server, destination / "server.pfx", pki / "pfx-password")
    shutil.copyfile(gateways[1], work / "ingress/client-ca.pem")
    persisted_roots = [work / "control/tls-ca.pem", work / "consumer/configuration/tls-ca.pem",
                       work / "dispatcher/tls-ca.pem"]
    for root in persisted_roots:
        shutil.copyfile(cloud[1], root)

    database = {name: secrets.token_hex(24) for name in
                ["migrator", "ingress", "control", "worker", "dispatcher", "keycloak"]}
    write_env(work / "postgres/runtime.env", dict(POSTGRES_USER="dc_migrator", POSTGRES_DB="device_connect",
                                                 POSTGRES_PASSWORD=database["migrator"]))
    roles = [f"CREATE ROLE dc_{name} NOLOGIN NOBYPASSRLS;\n"
             f"CREATE ROLE dc_{name}_login LOGIN NOBYPASSRLS PASSWORD '{database[name]}';\n"
             f"GRANT dc_{name} TO dc_{name}_login;"
             for name in ("ingress", "control", "worker", "dispatcher")]
    roles.extend([f"CREATE ROLE dc_keycloak LOGIN NOBYPASSRLS PASSWORD '{database['keycloak']}';",
                  "CREATE DATABASE dc_identity OWNER dc_keycloak;",
                  "REVOKE CONNECT ON DATABASE device_connect FROM PUBLIC;",
                  "REVOKE CONNECT ON DATABASE dc_identity FROM PUBLIC;",
                  "GRANT CONNECT ON DATABASE device_connect TO dc_ingress, dc_control, dc_worker, dc_dispatcher;",
                  "GRANT CONNECT ON DATABASE dc_identity TO dc_keycloak;"])
    write(work / "postgres/00-roles.sql", "\n".join(roles) + "\n", 0o444)

    def dsn(name):
        return f"Host=postgres;Database=device_connect;Username=dc_{name}_login;Password={database[name]};SSL Mode=Disable"

    write_env(work / "auth/runtime.env", dict(KC_DB="postgres",
              KC_DB_URL="jdbc:postgresql://postgres:5432/dc_identity", KC_DB_USERNAME="dc_keycloak",
              KC_DB_PASSWORD=database["keycloak"], KC_HOSTNAME="https://localhost:8543",
              KC_HTTPS_PORT=8543, KC_HTTP_ENABLED="false", KC_HTTPS_CERTIFICATE_FILE="/tls/server.pem",
              KC_HTTPS_CERTIFICATE_KEY_FILE="/tls/server.key", KC_FEATURES="device-flow",
              KC_CACHE="local"))
    context_secret, consumer_secret = secrets.token_hex(32), secrets.token_hex(32)
    write(work / "auth/context-client-secret", context_secret)
    write(work / "consumer/configuration/client-secret", consumer_secret)
    users = []
    for site in sites:
        username = "operator-" + site["label"]
        password = secrets.token_hex(16)
        write(work / "auth" / (username + "-password"), password + "\n")
        users.append(dict(id=site["operatorId"], username=username, enabled=True,
                          firstName="Synthetic", lastName="Operator " + site["label"],
                          email=username + "@device-connect.invalid", emailVerified=True,
                          credentials=[dict(type="password", value=password, temporary=False)]))
    write_json(work / "auth/device-connect-realm.json", realm(users, context_secret, consumer_secret), 0o444)

    write_env(work / "ingress/runtime.env", dict(DC_INGRESS_BIND_ADDRESS="0.0.0.0", DC_INGRESS_PORT=8443,
              DC_INGRESS_DATABASE=dsn("ingress"), DC_CLIENT_CA="/configuration/client-ca.pem",
              DC_SERVER_PFX="/configuration/server.pfx", DC_SERVER_PFX_PASSWORD=pfx_password))
    write_env(work / "control/runtime.env", dict(DC_CONTROL_BIND_ADDRESS="0.0.0.0", DC_CONTROL_PORT=8444,
              DC_CONTROL_DATABASE=dsn("control"), DC_CONTROL_PFX="/configuration/server.pfx",
              DC_CONTROL_PFX_PASSWORD=pfx_password, DC_OIDC_AUTHORITY=ISSUER, DC_OIDC_AUDIENCE=AUDIENCE,
              DC_OIDC_CA="/configuration/tls-ca.pem", DC_OIDC_BACKCHANNEL_HOST="keycloak"))
    site = sites[0]
    write_env(work / "worker/runtime.env", dict(DC_WORKER_POSTGRES=dsn("worker"),
              DC_WORKER_TENANT_ID=site["tenantId"], DC_WORKER_FACILITY_ID=site["facilityId"],
              DC_WORKER_ACTOR_ID=str(uuid.uuid4()), DC_WORKER_PARSERS_FILE="/ipc/runtime/deployments.json"))
    write_env(work / "dispatcher/runtime.env", dict(DC_DISPATCH_DATABASE=dsn("dispatcher")))
    write_env(work / "consumer/runtime.env", dict(DC_CONSUMER_PFX_PASSWORD=pfx_password))
    destination, route_key = str(uuid.uuid4()), "dc-demo-route"
    webhook_key = secrets.token_bytes(48)
    write(work / "consumer/configuration/webhook.key", webhook_key)
    write(work / "dispatcher/webhook.key", webhook_key)
    write_json(work / "consumer/configuration/consumer.json",
               dict(bindIp="172.29.231.3", bindPort=8555, serverPfxPath="server.pfx",
                    cloudOrigin="https://control:8444/", cloudApprovedIp="172.29.231.2", cloudRootPath="tls-ca.pem",
                    keycloakTokenEndpoint=ISSUER + "/protocol/openid-connect/token",
                    keycloakApprovedIp="172.29.230.2", keycloakRootPath="tls-ca.pem",
                    keycloakClientId="dc-consumer-demo", keycloakSecretPath="client-secret",
                    databasePath="/application/synthetic.sqlite",
                    keys=[dict(keyId=route_key, keyPath="webhook.key")]))
    write_json(work / "dispatcher/routes.json",
               [dict(tenantId=site["tenantId"], facilityId=site["facilityId"], destinationId=destination,
                     origin="https://consumer:8555/", approvedIp="172.29.231.3", keyId=route_key,
                     keyPath="webhook.key", rootPath="tls-ca.pem")])
    write_json(work / "fixture.json", dict(sites=sites, issuer=ISSUER, audience=AUDIENCE,
                                          destinationId=destination, routeKeyId=route_key))
    write_env(work / "compose.env", dict(DC_HOST_UID=os.getuid(), DC_HOST_GID=os.getgid()))
    write(work / ".bootstrap-complete", "Synthetic reference only.\n")


def main():
    os.umask(0o077)
    if DEV.is_dir() and not DEV.is_symlink() and (DEV / ".bootstrap-complete").is_file():
        print("Private synthetic configuration already exists.")
        return
    if DEV.exists() or DEV.is_symlink():
        raise SystemExit(".dev already exists without a Device Connect bootstrap marker.")
    staging = ROOT / ".local"
    if staging.is_symlink():
        raise SystemExit("The local bootstrap staging directory must not be a symlink.")
    staging.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="dc-bootstrap-", dir=staging) as scratch:
        work = Path(scratch) / "generated"
        work.mkdir()
        provision(work)
        if DEV.exists():
            raise SystemExit("Another process initialized .dev.")
        work.rename(DEV)
    print("Private synthetic configuration created in .dev. Continue with ./scripts/package-parser.sh.")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError:
        raise SystemExit("OpenSSL could not generate the private synthetic reference certificates.")
