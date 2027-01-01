"""Drive one fresh synthetic lossless path through the real Build 01 services."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import time
import uuid

from bootstrap import CONSUMER_SCOPES, CONTEXT_SCOPES, DEV, HUMAN_SCOPES, ROOT
from urllib.error import URLError

from direct_workspace import DirectWorkspace
from local_http import AUTH, CONTROL, HttpRefusal, claims_for_bootstrap, request, service_token, wait_for_idp

RAW = b"DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n"


def until(operation, description, seconds=45):
    expires = time.monotonic() + seconds
    while time.monotonic() < expires:
        result = operation()
        if result:
            return result
        time.sleep(0.4)
    raise RuntimeError(description + " did not complete within the reference timeout.")


def authorize(metadata, site, automated):
    client = "dc-operator"
    username = "operator-" + site["label"]
    grant = request(metadata["device_authorization_endpoint"], form={"client_id": client})
    verification = grant.get("verification_uri_complete") or grant["verification_uri"]
    if not verification.startswith(AUTH + "/realms/device-connect/"):
        raise RuntimeError("The local browser verification URI is incorrect.")
    browser = None
    if automated:
        browser = subprocess.Popen(["node", ROOT / "ops/browser/device-grant.mjs"], stdin=subprocess.PIPE)
        assert browser.stdin is not None
        browser.stdin.write(json.dumps(dict(verificationUri=verification, userCode=grant["user_code"], username=username)).encode())
        browser.stdin.close()
    else:
        print(f"Open {verification} and sign in to the synthetic realm as {username}.", flush=True)
        print("Enter the Device Grant code", grant["user_code"], "if requested.", flush=True)
        print(f"The generated password is in .dev/auth/{username}-password.", flush=True)
    try:
        interval = max(1, min(int(grant.get("interval", 5)), 30))
        expires = time.monotonic() + min(int(grant["expires_in"]), 600)
        while time.monotonic() + interval < expires:
            time.sleep(interval)
            if browser is not None and browser.poll() not in (None, 0):
                raise RuntimeError("The synthetic human browser verification failed.")
            try:
                body = request(metadata["token_endpoint"], form={
                    "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                    "device_code": grant["device_code"], "client_id": client
                })
            except HttpRefusal as error:
                if error.code == "slow_down":
                    interval += 5
                elif error.code != "authorization_pending":
                    raise
                continue
            token = body["access_token"]
            identity = claims_for_bootstrap(token, client, HUMAN_SCOPES)
            if identity["sub"] != site["operatorId"]:
                raise RuntimeError("The signed Device Grant belongs to another synthetic operator.")
            return token
        raise RuntimeError("The synthetic Device Grant expired.")
    finally:
        if browser is not None:
            if browser.poll() is None:
                browser.terminate()
            try:
                browser.wait(timeout=10)
            except subprocess.TimeoutExpired:
                browser.kill()
                browser.wait()


def run_gateway():
    dotnet = os.environ.get("DOTNET_HOST_PATH", "dotnet")
    release = Path("bin/Release/net10.0")
    simulator = ROOT / "src/DeviceConnect.Simulator" / release / "DeviceConnect.Simulator.dll"
    gateway = ROOT / "src/DeviceConnect.Edge.Cli" / release / "DeviceConnect.Edge.Cli.dll"
    env = dict(os.environ, DEVICE_CONNECT_DEV_PFX_PASSWORD=(DEV / "pki/pfx-password").read_text().strip())
    edge = subprocess.Popen([dotnet, gateway, "--synthetic", DEV / "edge/a", DEV / "edge-state"],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        result = subprocess.run([dotnet, simulator, "5077", "fragmented", "4000"], check=True, timeout=85,
                                stdout=subprocess.PIPE, text=True)
        if "Verified 1 synthetic acknowledgement(s)." not in result.stdout or edge.poll() is not None:
            raise RuntimeError("The real edge did not acknowledge the synthetic source.")
        return edge
    except BaseException:
        stop(edge)
        raise


def stop(process):
    if process.poll() is None:
        process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def main(automated, receipt_faults, workspace=None):
    fault_state = DEV / "faults/state"
    if receipt_faults and (not fault_state.is_dir() or any(fault_state.iterdir())):
        raise RuntimeError("The receipt fault run requires a fresh, closed test fault overlay.")
    fixture = json.loads((DEV / "fixture.json").read_text())
    site = fixture["sites"][0]
    metadata = wait_for_idp()
    context_client, _ = service_token("dc-context-demo", DEV / "auth/context-client-secret", CONTEXT_SCOPES)
    consumer, _ = service_token("dc-consumer-demo", DEV / "consumer/configuration/client-secret", CONSUMER_SCOPES)

    def api(path, token, body=None, key=None):
        return request(CONTROL + "/api/v1" + path + "?facilityId=" + site["facilityId"],
                       token=token, body=body, key=key)

    def provision_context():
        try:
            return api("/contexts", context_client, body=dict(schemaVersion="1.0", facilityId=site["facilityId"],
                identifier=dict(system="urn:dc:demo:order", value="TEST-ORDER-1001"), subjectRef=None,
                sourceVersion="1", state="ACTIVE"), key="bootstrap-context-v1")
        except HttpRefusal as refusal:
            if refusal.status not in (401, 429, 503):
                raise
            return None
        except (URLError, TimeoutError):
            return None

    context = until(provision_context, "Synthetic context provisioning")
    operator = authorize(metadata, site, automated)
    if api("/review-items", operator)["items"]:
        raise RuntimeError("The E2E demo requires a fresh synthetic facility with no prior raw evidence.")

    if workspace is not None:
        workspace.start(context)

    edge = run_gateway()
    try:
        def ready_review():
            for row in api("/review-items", operator)["items"]:
                if row.get("reason") == "AWAITING_REVIEW" and row.get("state") == "DONE":
                    return api("/review-items/" + row["reviewId"], operator)
            return None

        review = until(ready_review, "Durable ingestion and independent parse")
        digest = hashlib.sha256(RAW).hexdigest()
        evidence = review["evidence"]
        if (evidence["payloadSha256"], evidence["right"], evidence["left"]) != (digest, "15.0", "16.00"):
            raise RuntimeError("Review evidence did not preserve the exact frame and decimal lexemes.")
        edge.terminate()
        edge.wait(timeout=10)
        receipt_path = "https://localhost:8443/api/v1/edge/raw-records/" + review["reviewId"] + "/receipt"
        if request(receipt_path, gateway="a").get("payloadSha256") != digest:
            raise RuntimeError("Tenant A did not receive an exact durable receipt.")
        expect_denial(404, lambda: request(receipt_path, gateway="b"))
        if automated:
            foreign_operator = authorize(metadata, fixture["sites"][1], automated=True)
            expect_denial(403, lambda: api("/review-items/" + review["reviewId"], foreign_operator))
            expect_denial(404, lambda: request(CONTROL + "/api/v1/review-items/" + review["reviewId"],
                                               token=foreign_operator))
        action = dict(schemaVersion="1.0", expectedVersion=review["expectedVersion"],
                      contextId=context["contextId"], contextVersion=context["contextVersion"],
                      reason="Synthetic source evidence and reference order checked during Build 01 validation.")
        decision_path = "/review-items/" + review["reviewId"] + "/approve"
        expect_denial(403, lambda: api(decision_path, context_client, body=action, key="service-denial-example"))

        if not automated:
            print("Verified synthetic order TEST-ORDER-1001 and derived evidence R=15.0, L=16.00.")
            if input("Type APPROVE to record the technical decision: ") != "APPROVE":
                raise RuntimeError("The technical decision was not approved.")
        approval = api(decision_path, operator, body=action, key=str(uuid.uuid4()))
        event_id = approval["eventId"]
        result_id = approval["resultId"]

        def delivery_status():
            delivery = api("/deliveries/" + event_id, operator)["deliveries"]
            if len(delivery) != 1 or delivery[0]["destinationId"] != fixture["destinationId"]:
                raise RuntimeError("The approved reference destination is not the only route.")
            if delivery[0]["state"] in ("APPLICATION_REJECTED", "DEAD_LETTER", "UNCERTAIN"):
                raise RuntimeError("Consumer application confirmation failed.")
            return delivery[0]["state"]

        consumer_file = workspace.sqlite if workspace is not None else (
            DEV / "consumer/data/synthetic.sqlite").as_uri() + "?mode=ro"

        def consumer_commit(expected_states):
            try:
                with sqlite3.connect(consumer_file, uri=True) as db:
                    row = db.execute("""SELECT i.result_id, i.revision, r.commit_ref, o.state
                         FROM inbox i JOIN result_revision r ON r.result_id = i.result_id AND r.revision = i.revision
                         JOIN receipt_outbox o USING (event_id) WHERE i.event_id = ?""", (event_id,)).fetchone()
                    return row and row[:2] == (result_id, 1) and len(row[2]) > 0 and row[3] in expected_states
            except sqlite3.OperationalError:
                return False

        if workspace is not None:
            until(lambda: delivery_status() == "TRANSPORT_ACCEPTED" and workspace.staged(event_id, result_id),
                  "Authenticated transport staged without application commit")
            if workspace.cloud_receipts(site["tenantId"], site["facilityId"], fixture["destinationId"], event_id):
                raise RuntimeError("A cloud application receipt was recorded before explicit browser Save.")
            browser_receipt = workspace.browser("save")

        if receipt_faults:
            until(lambda: (fault_state / "delay-observed.json").is_file() and
                  consumer_commit(("PENDING", "REPORTING")), "Consumer commit with delayed authenticated receipt")
            if delivery_status() == "APPLICATION_CONFIRMED":
                raise RuntimeError("An HTTP transport response wrongly confirmed a consumer application commit.")
            with (fault_state / "allow-receipts").open("x") as release:
                release.write("release one test receipt\n")

        until(lambda: delivery_status() == "APPLICATION_CONFIRMED",
              "Authenticated consumer application confirmation", seconds=90)
        until(lambda: consumer_commit(("SENT",)), "Durable consumer inbox, application commit and receipt", seconds=90)
        if receipt_faults:
            dropped = json.loads((fault_state / "response-dropped.json").read_text())
            replay = json.loads((fault_state / "replay-confirmed.json").read_text())
            if (dropped["upstreamStatus"], replay["upstreamStatus"]) != (201, 200) or (
                    dropped["bodySha256"] != replay["bodySha256"]):
                raise RuntimeError("The dropped committed receipt did not recover with an exact idempotent replay.")
            print("PASS delayed receipt after local consumer commit and lost 201 response recovered via exact 200 replay.")
        if workspace is not None:
            workspace.check_committed(site, fixture["destinationId"], event_id, browser_receipt)
            print("PASS direct browser operator mTLS, separate transport, explicit Save and exact authenticated cloud receipt.")
        representation = api(f"/results/{result_id}/revisions/1", consumer)
        observations = representation["observations"]
        if [item["valueOriginal"] for item in observations] != ["15.0", "16.00"] or any(
                item["unitOriginal"] is not None or item["unitProfileDeclared"] != "mmHg" for item in observations):
            raise RuntimeError("The result representation changed source fidelity.")

        print("PASS synthetic TCP → encrypted edge → mTLS ingest → signed parser → human technical approval → signed webhook → durable application receipt.")
    finally:
        stop(edge)


def expect_denial(status, operation):
    try:
        operation()
    except HttpRefusal as refusal:
        if refusal.status == status:
            return
        raise
    raise RuntimeError(f"A known synthetic resource was accessible when HTTP {status} was expected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--automated", action="store_true")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--receipt-faults", action="store_true")
    modes.add_argument("--direct-workspace", action="store_true")
    options = parser.parse_args()
    try:
        with ExitStack() as resources:
            workspace = DirectWorkspace() if options.direct_workspace else None
            if workspace is not None:
                resources.callback(workspace.close)
            main(options.automated, options.receipt_faults, workspace)
    except (ValueError, RuntimeError, KeyError, OSError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, (HttpRefusal, RuntimeError)) else type(error).__name__
        raise SystemExit("Synthetic end-to-end verification failed. " + message) from None
