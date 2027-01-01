"""Stage the optional synthetic catalog listener and its dedicated database login."""
import os
from pathlib import Path
import secrets
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bootstrap

dev = bootstrap.DEV
output = dev / "catalog"
if not (dev / ".bootstrap-complete").is_file() or output.exists():
    raise SystemExit("Use a fresh synthetic catalog configuration.")
os.umask(0o077)
output.mkdir(mode=0o700)
tls_ca = (dev / "pki/tls-ca.key", dev / "pki/tls-ca.pem")
certificate = bootstrap.leaf(output / "tls", "private catalog", tls_ca, "serverAuth", ["localhost", "catalog"])
tls_password = secrets.token_hex(32)
temporary_password = output / ".pfx-password"
bootstrap.write(temporary_password, tls_password + "\n")
try:
    bootstrap.export_pfx(certificate, output / "server.pfx", temporary_password)
finally:
    temporary_password.unlink()
    for file in certificate:
        file.unlink()
shutil.copyfile(tls_ca[1], output / "tls-ca.pem")

password = secrets.token_hex(32)
bootstrap.write(output / "database-role.sql", f"""BEGIN;
CREATE ROLE dc_catalog_login LOGIN NOBYPASSRLS PASSWORD '{password}';
GRANT dc_catalog TO dc_catalog_login;
GRANT CONNECT ON DATABASE device_connect TO dc_catalog_login;
COMMIT;
""")
bootstrap.write_env(output / "runtime.env", {
    "DC_CATALOG_DATABASE": f"Host=postgres;Database=device_connect;Username=dc_catalog_login;Password={password};SSL Mode=Disable",
    "DC_CATALOG_BIND_ADDRESS": "0.0.0.0",
    "DC_CATALOG_PORT": 8453,
    "DC_CATALOG_PFX": "/configuration/server.pfx",
    "DC_CATALOG_PFX_PASSWORD": tls_password,
    "DC_OIDC_AUTHORITY": bootstrap.ISSUER,
    "DC_OIDC_AUDIENCE": bootstrap.AUDIENCE,
    "DC_OIDC_CA": "/configuration/tls-ca.pem",
    "DC_OIDC_BACKCHANNEL_HOST": "keycloak",
})
print("Prepared the private synthetic HTTPS catalog.")
