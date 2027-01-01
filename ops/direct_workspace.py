"""Provision and drive the direct receiver browser inside its private Docker namespace."""
import datetime as dt
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import tempfile
import time
import uuid
from contextlib import closing
from pathlib import Path

from bootstrap import DEV, ROOT, authority, certificate_digest, export_pfx, leaf, openssl, write, write_json


def canonical_uuid(text):
    parsed = uuid.UUID(text)
    if parsed.int == 0 or str(parsed) != text:
        raise ValueError("The synthetic context or delivery identifier is invalid.")
    return text


class DirectWorkspace:
    def __init__(self):
        self.folder = DEV / "direct-workspace"
        self.compose = [str(ROOT / "ops/compose.sh"), "-f", "compose.yaml", "-f", "ops/compose.direct-workspace.yaml"]
        self.image = "dc-direct-browser-" + uuid.uuid4().hex
        self.consumer = None
        self.image_built = False

    @property
    def sqlite(self):
        return (self.folder / "state/workspace.sqlite").as_uri() + "?mode=ro"

    def start(self, context):
        if platform.system() != "Linux" or os.getuid() == 0 or not (DEV / ".bootstrap-complete").is_file() or self.folder.exists():
            raise RuntimeError("Use a fresh synthetic Build 01 fixture on a non-root Linux Docker host.")
        docker_host = os.environ.get("DOCKER_HOST") or subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], text=True, timeout=10).strip()
        if not docker_host.startswith("unix://"):
            raise RuntimeError("The direct workspace proof requires a local Docker daemon.")
        context_id = canonical_uuid(context["contextId"])
        revision = context["contextVersion"]
        if type(revision) is not int or revision < 1:
            raise ValueError("The synthetic context revision is invalid.")

        with tempfile.TemporaryDirectory(prefix="direct-workspace-", dir=DEV) as temp:
            scratch = Path(temp)
            ready = scratch / "ready"
            configuration = ready / "configuration"
            operator = ready / "operator"
            for directory in (configuration, operator, ready / "state"):
                directory.mkdir(mode=0o700, parents=True)
            site_ca = DEV / "pki/tls-ca"
            server = leaf(scratch / "server", "direct consumer workspace",
                          (site_ca.with_suffix(".key"), site_ca.with_suffix(".pem")),
                          "serverAuth", ["consumer", "localhost"])
            export_pfx(server, configuration / "server.pfx", DEV / "pki/pfx-password")

            operator_ca = authority(scratch / "operator-ca", "direct workspace operator CA")
            operator_pair = leaf(scratch / "operator-peer", "direct workspace operator", operator_ca, "clientAuth")
            operator_pin = certificate_digest(operator_pair[1], scratch / "operator.cer")
            openssl("x509", "-in", operator_ca[1], "-outform", "DER", "-out", configuration / "operator-ca.cer")
            password = os.urandom(24).hex()
            write(operator / "operator.password", password + "\n")
            export_pfx(operator_pair, operator / "operator.pfx", operator / "operator.password")
            write(operator / "server-ca.pem", site_ca.with_suffix(".pem").read_bytes())
            openssl("x509", "-in", site_ca.with_suffix(".pem"), "-outform", "DER", "-out", operator / "server-ca.cer")

            config = json.loads((DEV / "consumer/configuration/consumer.json").read_text())
            for key in ("cloudRootPath", "keycloakRootPath", "keycloakSecretPath"):
                config[key] = "/configuration/" + Path(config[key]).name
            config["keys"] = [{**entry, "keyPath": "/configuration/" + Path(entry["keyPath"]).name}
                              for entry in config["keys"]]
            expires = dt.datetime.now(dt.UTC) + dt.timedelta(hours=2)
            config.update(serverPfxPath="/direct-workspace/server.pfx", databasePath="/direct-state/workspace.sqlite",
                          workspace=dict(origin="https://localhost:8457/", operatorCaPath="/direct-workspace/operator-ca.cer",
                                         operatorCertificateSha256=operator_pin, contextId=context_id, contextVersion=revision,
                                         externalIdentifier="TEST-ORDER-1001",
                                         expiresAtUtc=expires.isoformat(timespec="milliseconds").replace("+00:00", "Z")))
            write_json(configuration / "consumer.json", config)
            ready.rename(self.folder)

        subprocess.run(["docker", "build", "-t", self.image, "-f", "ops/direct-workspace/Browser.Dockerfile", "."],
                       check=True, timeout=300)
        self.image_built = True
        subprocess.run([*self.compose, "up", "-d", "--build", "--no-deps", "--force-recreate", "consumer"],
                       check=True, timeout=480)
        containers = subprocess.check_output([*self.compose, "ps", "-q", "consumer"],
                                             text=True, timeout=15).splitlines()
        if len(containers) != 1 or not containers[0] or any(c not in "0123456789abcdef" for c in containers[0]):
            raise RuntimeError("The fixture could not identify exactly one direct consumer.")
        self.consumer = subprocess.check_output(["docker", "inspect", "--format", "{{.Id}}", containers[0]],
                                               text=True, timeout=15).strip()
        if len(self.consumer) != 64 or any(c not in "0123456789abcdef" for c in self.consumer):
            raise RuntimeError("The fixture could not identify exactly one direct consumer.")
        ports = subprocess.check_output(["docker", "inspect", "--format", "{{json .HostConfig.PortBindings}}", self.consumer],
                                        text=True, timeout=15)
        if json.loads(ports):
            raise RuntimeError("The workspace consumer must have no host port publications.")

        # The private HTTPS probe is completed before any eligible delivery can start.
        expires = time.monotonic() + 45
        while time.monotonic() < expires:
            try:
                self.browser("probe")
                return
            except subprocess.CalledProcessError:
                time.sleep(1)
        raise RuntimeError("The pinned private operator browser could not reach the direct workspace.")

    def browser(self, operation):
        command = [
            "docker", "run", "--rm", "--network", "container:" + self.consumer, "--init", "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev", "--shm-size", "256m", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
            "--mount", f"type=bind,src={self.folder / 'operator'},dst=/operator,readonly",
            "--env", "NODE_EXTRA_CA_CERTS=/operator/server-ca.pem", "--entrypoint", "node",
            self.image, "direct-workspace.mjs", "/operator", operation,
        ]
        return subprocess.check_output(command, text=True, timeout=45).strip()

    def staged(self, event_id, result_id):
        try:
            with closing(sqlite3.connect(self.sqlite, uri=True)) as db:
                row = db.execute("""
                    SELECT event_id,representation,representation_sha256 FROM workspace_staged WHERE id=1
                    """).fetchone()
                if row is None:
                    return False
                event, representation, digest = row
                result = json.loads(representation)
                if (event != event_id or result["resultId"] != result_id or
                        hashlib.sha256(representation).hexdigest() != digest or
                        [item["valueOriginal"] for item in result["observations"]] != ["15.0", "16.00"]):
                    raise RuntimeError("Staged consumer evidence does not match the expected exact result.")
                for table in ("inbox", "result_revision", "receipt_outbox"):
                    count, = db.execute("SELECT count(*) FROM " + table).fetchone()
                    if count != 0:
                        raise RuntimeError("The direct workspace recorded an application result before Save.")
                return True
        except sqlite3.OperationalError:
            return False

    def cloud_receipts(self, tenant, facility, destination, event):
        tenant, facility, destination, event = map(canonical_uuid, (tenant, facility, destination, event))
        return subprocess.check_output([
            *self.compose, "exec", "-T", "postgres", "psql", "-XqAt", "-v", "ON_ERROR_STOP=1",
            "-U", "dc_migrator", "-d", "device_connect", "-c",
            f"""SELECT receipt_id,external_commit_ref,body_digest,outcome FROM dc.consumer_receipt
                WHERE tenant_id='{tenant}' AND facility_id='{facility}' AND destination_id='{destination}'
                  AND event_id='{event}' ORDER BY receipt_id""",
        ], text=True, timeout=12).splitlines()

    def check_committed(self, site, destination, event_id, browser_receipt):
        canonical_uuid(browser_receipt)
        with closing(sqlite3.connect(self.sqlite, uri=True)) as db:
            committed = db.execute("""
                SELECT o.receipt_id,r.commit_ref,o.receipt_body FROM inbox i
                JOIN result_revision r USING (result_id,revision) JOIN receipt_outbox o USING (event_id)
                WHERE i.event_id=? AND o.state='SENT'
                """, (event_id,)).fetchall()
        cloud_receipts = self.cloud_receipts(site["tenantId"], site["facilityId"], destination, event_id)
        if len(committed) != 1 or committed[0][0] != browser_receipt:
            raise RuntimeError("The browser receipt does not identify the exact durable local application record.")
        receipt, reference, body = committed[0]
        if cloud_receipts != [f"{receipt}|{reference}|{hashlib.sha256(body).hexdigest()}|APPLICATION_CONFIRMED"]:
            raise RuntimeError("The cloud did not accept the exact durable direct application receipt.")

    def close(self):
        if self.image_built:
            subprocess.run(["docker", "image", "rm", self.image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=15, check=False)
