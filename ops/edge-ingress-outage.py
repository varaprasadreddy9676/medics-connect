"""Stop the ingress listener and prove exact recovery of two synthetic device frames."""
import base64
import datetime as dt
import hashlib
import http.client
import json
import os
import re
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import closing
from pathlib import Path

from bootstrap import DEV, ROOT

PROFILE = DEV / "edge/a"
PORT = 8443
DEVICE_PORT = 5077
ASSIGNMENTS = "/api/v1/edge/assignments"
RAW = "/api/v1/edge/raw-records"
MIDS = ("SIM-0001", "SIM-0002")
FRAMES = tuple(f"DC1|MID={mid}|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n".encode("ascii") for mid in MIDS)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def command(*args, input=None, timeout=25):
    completed = subprocess.run(args, cwd=ROOT, input=input, text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    require(completed.returncode == 0, f"{args[0]} {args[1]} failed (exit {completed.returncode}).")
    return completed.stdout.strip()


def canonical_uuid(value):
    require(str(uuid.UUID(value)) == value, "Expected a canonical synthetic fixture UUID.")
    return value


def wait_for(label, timeout, probe):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = probe()
        if value is not None:
            return value
        time.sleep(0.25)
    raise RuntimeError(f"{label} timed out after {timeout} seconds.")


def require_closed(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass
    except ConnectionRefusedError:
        return
    raise RuntimeError(f"Unexpected loopback listener on TCP port {port}.")


def inspect_service(service):
    container = command("./ops/compose.sh", "-f", "compose.yaml", "ps", "-a", "-q", service)
    require(re.fullmatch(r"[0-9a-f]{64}", container), f"Expected one exact Compose {service} container.")
    fields = (
        '{{ index .Config.Labels "com.docker.compose.project" }}',
        '{{ index .Config.Labels "com.docker.compose.service" }}',
        '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}',
        '{{ index .Config.Labels "com.docker.compose.project.config_files" }}',
        "{{.State.Running}}",
    )
    state = command("docker", "inspect", "--format", "\n".join(fields), container).splitlines()
    require(state == ["device-connect-reference", service, str(ROOT), str(ROOT / "compose.yaml"), "true"],
            f"{service} must be running in this checkout's base reference Compose project.")
    return container


class Fixture:
    def __init__(self):
        require(sys.platform == "linux", "This proof is scoped to the Linux Compose reference environment.")
        require(not any(os.environ.get(name) for name in ("DOCKER_HOST", "DOCKER_CONTEXT", "COMPOSE_PROJECT_NAME")),
                "Use the standard reference project and a local Docker context.")
        docker = command("docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}")
        require(docker.startswith("unix:///"), "A local Unix Docker endpoint is required.")
        require(not DEV.is_symlink() and
                (DEV / ".bootstrap-complete").read_text() == "Synthetic reference only.\n",
                "A bootstrapped synthetic fixture from this checkout is required.")
        standard_state = DEV / "edge-state"
        require(not standard_state.is_symlink() and not any(standard_state.iterdir()),
                "The standard synthetic edge state must be untouched.")
        self.site = next(row for row in json.loads((DEV / "fixture.json").read_text())["sites"] if row["label"] == "a")
        self.assignment = json.loads((PROFILE / "assignment.json").read_text())
        for field in ("tenantId", "facilityId", "gatewayId", "assignmentId", "deviceId"):
            canonical_uuid(self.site[field])
            if field != "facilityId":
                require(self.site[field] == self.assignment[field], "The synthetic assignment scope changed.")
        self.lock = self.assignment["profileLockSha256"]
        require(self.assignment["syntheticOnly"] is True and type(self.assignment["generation"]) is int and
                self.assignment["generation"] == 1 and self.assignment["cloudOrigin"] == "https://localhost:8443/" and
                self.assignment["tcpPort"] == DEVICE_PORT and re.fullmatch(r"[0-9a-f]{64}", self.lock),
                "The signed generation-one loopback assignment is required.")
        self.context = ssl.create_default_context(cafile=DEV / "pki/tls-ca.pem")
        self.context.load_cert_chain(DEV / "pki/gateway-a.pem", DEV / "pki/gateway-a.key")
        self.ingress = inspect_service("ingress")
        self.postgres = inspect_service("postgres")

    def https(self, path, envelope=None):
        with closing(http.client.HTTPSConnection("localhost", PORT, timeout=5, context=self.context)) as client:
            body = json.dumps(envelope, separators=(",", ":")).encode() if envelope is not None else None
            client.request("POST" if body is not None else "GET", path, body,
                           {"Content-Type": "application/json"} if body is not None else {})
            response = client.getresponse()
            data = response.read(96 * 1024 + 1)
            require(len(data) <= 96 * 1024, "Unexpected ingress response size.")
            return response.status, json.loads(data)

    def ready(self):
        try:
            status, rows = self.https(ASSIGNMENTS)
        except (ConnectionRefusedError, ConnectionResetError, http.client.RemoteDisconnected, TimeoutError):
            return None
        if status == 503:
            return None
        require(status == 200 and len(rows) == 1 and
                all(rows[0][key] == self.site[key] for key in ("assignmentId", "deviceId", "gatewayId")) and
                rows[0]["generation"] == "1" and rows[0]["profileLockSha256"] == self.lock,
                "The live mTLS endpoint does not serve the exact synthetic assignment.")
        return rows[0]

    def database(self):
        # UUIDs were validated above. Only fixture-wide counts and site a's evidence are read.
        scope = (
            f"tenant_id = '{self.site['tenantId']}' AND facility_id = '{self.site['facilityId']}'"
        )
        sql = f"""
            BEGIN READ ONLY;
            SET LOCAL statement_timeout = '5s';
            WITH facility_raw AS (
                SELECT * FROM dc.raw_record WHERE {scope}
            ), facility_receipt AS (
                SELECT * FROM dc.receipt WHERE {scope}
            )
            SELECT jsonb_build_object(
                'next', (SELECT expected_sequence FROM dc.assignment
                         WHERE {scope} AND assignment_id = '{self.site['assignmentId']}'
                           AND gateway_id = '{self.site['gatewayId']}' AND generation = 1 AND active),
                'rawCount', (SELECT count(*) FROM dc.raw_record),
                'receiptCount', (SELECT count(*) FROM dc.receipt),
                'rows', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                    'rawId', raw.raw_id, 'sequence', raw.sequence, 'envelope', raw.envelope,
                    'payload', encode(raw.payload, 'hex'), 'receiptId', receipt.receipt_id
                ) ORDER BY raw.sequence)
                FROM (SELECT * FROM facility_raw ORDER BY sequence LIMIT 3) raw
                JOIN facility_receipt receipt USING (tenant_id, facility_id, raw_id)), '[]'),
                'accepts', COALESCE((SELECT jsonb_agg(resource_id ORDER BY recorded_at)
                    FROM (SELECT resource_id, recorded_at FROM dc.audit WHERE {scope}
                    AND actor_id = '{self.site['gatewayId']}' AND code = 'DURABLE_RECEIVED'
                    ORDER BY recorded_at LIMIT 3) accepted), '[]')
            );
            COMMIT;
        """
        return json.loads(command("docker", "exec", "-i", self.postgres, "psql", "-XqAt",
                                  "-v", "ON_ERROR_STOP=1", "-U", "dc_migrator", "-d", "device_connect", input=sql))

    def require_empty(self):
        require(self.database() == {"next": 1, "rawCount": 0, "receiptCount": 0, "rows": [], "accepts": []},
                "This probe requires a fresh seeded fixture with zero raw rows and receipts.")

    def require_outage(self):
        require(command("docker", "inspect", "--format", "{{.State.Running}}", self.ingress) == "false",
                "The verified ingress container is still running.")
        require_closed(PORT)
        self.require_empty()


def launch_edge(dotnet, gateway, state, env):
    return subprocess.Popen([dotnet, gateway, "--synthetic", PROFILE, state], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def stop_edge(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            raise RuntimeError("The edge did not shut down within ten seconds.")


def simulate(dotnet, simulator, scenario, expected_acks, edge):
    require_closed(DEVICE_PORT)
    output = command(dotnet, str(simulator), str(DEVICE_PORT), scenario, "4000", "2", timeout=75)
    require(f"Verified {expected_acks} synthetic acknowledgement(s)." in output.splitlines() and edge.poll() is None,
            f"The normal portable edge did not ACK the exact {scenario} fixture traffic.")


def journal_rows(journal):
    with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True, timeout=3)) as connection:
        return connection.execute(
            "SELECT sequence, raw_id, payload_digest, byte_length, disposition, received_at_utc, receipt "
            "FROM frames ORDER BY sequence"
        ).fetchall()


def verify_pending(journal):
    rows = journal_rows(journal)
    require(len(rows) == len(FRAMES) and len({row[1] for row in rows}) == len(FRAMES),
            "Each distinct ACKed frame must have one durable, distinct raw ID.")
    for index, (row, payload) in enumerate(zip(rows, FRAMES), start=1):
        canonical_uuid(row[1])
        require(row[:5] == (index, row[1], hashlib.sha256(payload).hexdigest(), len(payload), "") and row[6] is None,
                "An ACKed frame changed digest, length, order, disposition, or pending state.")
    return rows


def verify_drain(fixture, journal, pending, edge):
    require(edge.poll() is None, "The restarted edge exited before draining.")
    drained = journal_rows(journal)
    require([row[:6] for row in drained] == [row[:6] for row in pending],
            "The restarted edge changed its original raw identities.")
    if any(row[6] is None for row in drained):
        return None
    database = fixture.database()
    require((database["next"], database["rawCount"], database["receiptCount"], database["accepts"]) ==
            (3, 2, 2, [row[1] for row in pending]) and len(database["rows"]) == len(pending),
            "PostgreSQL did not accept each original ID exactly once in sequence order.")
    for row, cloud, payload, mid in zip(drained, database["rows"], FRAMES, MIDS):
        sequence, raw_id, digest, length, _, received_at, receipt_json = row
        envelope = cloud["envelope"]
        require((cloud["sequence"], cloud["rawId"], cloud["payload"]) == (sequence, raw_id, payload.hex()) and
                (envelope["rawId"], envelope["sequence"], envelope["receivedAtUtc"], envelope["payloadSha256"],
                 envelope["byteLength"], envelope["sourceMessageId"], envelope["payloadBase64"]) ==
                (raw_id, str(sequence), received_at, digest, length, mid, base64.b64encode(payload).decode("ascii")),
                "Cloud raw evidence differs from the original ACKed frame or journal identity.")
        receipt = json.loads(receipt_json)
        require(receipt["receiptId"] == cloud["receiptId"] and
                (receipt["status"], receipt["rawId"], receipt["generation"], receipt["sequence"],
                 receipt["payloadSha256"], receipt["byteLength"], receipt["assignmentId"],
                 receipt["profileLockSha256"]) ==
                ("DURABLE_RECEIVED", raw_id, "1", str(sequence), digest, length, fixture.site["assignmentId"],
                 fixture.lock),
                "The archived cloud receipt does not bind the exact drained frame.")
        require(fixture.https(f"{RAW}/{raw_id}/receipt") == (200, receipt),
                "The authenticated receipt lookup differs from the durable local receipt.")
        require(fixture.https(RAW, envelope) == (200, receipt),
                "An exact authenticated ingress replay did not return the original immutable receipt.")
    require(fixture.database() == database, "Exact replay changed cloud raw rows, receipts, ordering, or sequence.")
    return drained


def run():
    fixture = Fixture()
    assignment = wait_for("Initial mTLS ingress readiness", 40, fixture.ready)
    require(assignment["expectedSequence"] == "1", "The live synthetic lane already accepted records.")
    fixture.require_empty()
    require_closed(DEVICE_PORT)
    dotnet = os.environ.get("DOTNET_HOST_PATH", "dotnet")
    release = ROOT / "src"
    gateway = release / "DeviceConnect.Edge.Cli/bin/Release/net10.0/DeviceConnect.Edge.Cli.dll"
    simulator = release / "DeviceConnect.Simulator/bin/Release/net10.0/DeviceConnect.Simulator.dll"
    require(gateway.is_file() and simulator.is_file(), "Build the Release portable edge and simulator before the drill.")
    env = os.environ.copy()
    env["DEVICE_CONNECT_DEV_PFX_PASSWORD"] = (DEV / "pki/pfx-password").read_text().strip()

    edge = None
    with tempfile.TemporaryDirectory(prefix="edge-ingress-outage-", dir=DEV) as directory:
        state = Path(directory)
        journal = state / ("journal-" + uuid.UUID(fixture.site["assignmentId"]).hex + "-1.sqlite")
        try:
            command("docker", "stop", "--time", "10", fixture.ingress)
            fixture.require_outage()
            edge = launch_edge(dotnet, gateway, state, env)
            simulate(dotnet, simulator, "coalesced", 2, edge)
            pending = verify_pending(journal)
            fixture.require_outage()
            print("Verified two exact device ACKs and durable pending rows while ingress was stopped.", flush=True)

            stop_edge(edge)
            edge = launch_edge(dotnet, gateway, state, env)
            simulate(dotnet, simulator, "repeat", 3, edge)
            require(verify_pending(journal) == pending, "The offline edge restart or exact MID replay changed the journal.")
            fixture.require_outage()
            print("Verified offline edge restart keeps both identities and still ACKs exact device replay.", flush=True)

            command("docker", "start", fixture.ingress)
            wait_for("Recovered mTLS ingress readiness", 40, fixture.ready)
            drained = wait_for("Exact receipt drain", 90, lambda: verify_drain(fixture, journal, pending, edge))
            simulate(dotnet, simulator, "coalesced", 2, edge)
            require(journal_rows(journal) == drained, "Online exact device replay changed the durable journal.")
            require(verify_drain(fixture, journal, pending, edge) == drained,
                    "Online exact device replay changed cloud evidence.")
        finally:
            try:
                if edge is not None:
                    stop_edge(edge)
            finally:
                if command("docker", "inspect", "--format", "{{.State.Running}}", fixture.ingress) == "false":
                    command("docker", "start", fixture.ingress)
    print("PASS B01-04 synthetic outage and restart: exactly two original frames drained in order, with stable receipts.")


def interrupted(_signal, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, interrupted)
    try:
        run()
    except (KeyError, OSError, RuntimeError, ValueError, TypeError, sqlite3.Error, subprocess.SubprocessError,
            http.client.HTTPException, KeyboardInterrupt) as error:
        print(f"Edge ingress outage proof failed: {error or type(error).__name__}", file=sys.stderr)
        sys.exit(1)
