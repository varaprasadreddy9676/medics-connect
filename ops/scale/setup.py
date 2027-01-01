"""Stage independent short-lived synthetic gateway identities for a fresh ingress load fixture."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import bootstrap

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--tenants", type=int, default=5)
parser.add_argument("--gateways", type=int, default=100)
parser.add_argument("--devices-per-gateway", type=int, default=10)
args = parser.parse_args()
if not 1 <= args.tenants <= 20 or not args.tenants <= args.gateways <= 100 or not 1 <= args.devices_per_gateway <= 10:
    parser.error("Choose 1–20 tenants, up to 100 gateways, and 1–10 devices per gateway.")

dev = bootstrap.DEV
output = dev / "scale"
if not (dev / ".bootstrap-complete").is_file() or output.exists():
    raise SystemExit("Start with a fresh disposable reference workspace and no existing scale identities.")
os.umask(0o077)
output.mkdir(mode=0o700)
root = (dev / "pki/gateway-ca.key", dev / "pki/gateway-ca.pem")
sites = [(str(uuid.uuid4()), str(uuid.uuid4())) for _ in range(args.tenants)]
lock = hashlib.sha256(b"device-connect-synthetic-scale-ingress-v1").hexdigest()


def gateway_fixture(index):
    folder = output / f"gw-{index:03}"
    folder.mkdir(mode=0o700)
    tenant, facility = sites[index % len(sites)]
    gateway = str(uuid.uuid4())
    key, cert = bootstrap.leaf(folder / "client", f"scale gateway {index}", root, "clientAuth")
    fingerprint = bootstrap.certificate_digest(cert, folder / "client.der")
    lanes = [{"assignmentId": str(uuid.uuid4()), "deviceId": str(uuid.uuid4())}
             for _ in range(args.devices_per_gateway)]
    return {"tenantId": tenant, "facilityId": facility, "gatewayId": gateway, "folder": folder.name,
            "fingerprint": fingerprint, "lanes": lanes, "profileLockSha256": lock}


with ThreadPoolExecutor(max_workers=6) as pool:
    gateways = list(pool.map(gateway_fixture, range(args.gateways)))

statements = ["""BEGIN;
DO $fresh$ BEGIN
    IF EXISTS (SELECT 1 FROM dc.facility) THEN
        RAISE EXCEPTION 'Scale provisioning requires an empty disposable database.';
    END IF;
END $fresh$;"""]
for tenant, facility in sites:
    statements.append(f"INSERT INTO dc.facility VALUES ('{tenant}','{facility}');")
for gateway in gateways:
    tenant, facility, identity, fingerprint = (gateway[name] for name in ("tenantId", "facilityId", "gatewayId", "fingerprint"))
    statements.append("INSERT INTO dc.gateway_identity (tenant_id,facility_id,gateway_id,fingerprint) "
                      f"VALUES ('{tenant}','{facility}','{identity}','{fingerprint}');")
    for lane in gateway["lanes"]:
        statements.append("INSERT INTO dc.assignment (tenant_id,facility_id,assignment_id,generation,gateway_id,device_id,profile_lock,active) "
                          f"VALUES ('{tenant}','{facility}','{lane['assignmentId']}',1,'{identity}','{lane['deviceId']}','{lock}',true);")
statements.append("COMMIT;")
bootstrap.write(output / "seed.sql", "\n".join(statements) + "\n")
bootstrap.write_json(output / "inventory.json", {"syntheticOnly": True, "gateways": gateways, "tenants": args.tenants})
print(f"Staged {len(gateways)} disposable mTLS gateways, {len(gateways) * args.devices_per_gateway} devices and {len(sites)} tenants.")
