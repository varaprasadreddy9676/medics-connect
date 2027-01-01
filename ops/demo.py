"""Drive one fresh synthetic lossless path through the real Build 01 services."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
import uuid

from bootstrap import CONSUMER_SCOPES, CONTEXT_SCOPES, DEV, HUMAN_SCOPES, ROOT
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
    grant = request(metadata["device_authorization_endpoint"], form={"client_id": client})
    verification = grant.get("verification_uri_complete") or grant["verification_uri"]
    if not verification.startswith(AUTH + "/realms/device-connect/"):
        raise RuntimeError("The local browser verification URI is incorrect.")
    browser = None
    if automated:
        browser = subprocess.Popen(["node", ROOT / "ops/browser/device-grant.mjs"], stdin=subprocess.PIPE)
        assert browser.stdin is not None
        browser.stdin.write(json.dumps(dict(verificationUri=verification, userCode=grant["user_code"])).encode())
        browser.stdin.close()
    else:
        print("Open", verification, "and sign in to the synthetic realm as operator-a.", flush=True)
        print("Enter the Device Grant code", grant["user_code"], "if requested.", flush=True)
        print("The generated password is in .dev/auth/operator-a-password.", flush=True)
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


def main(automated):
    fixture = json.loads((DEV / "fixture.json").read_text())
    site = fixture["sites"][0]
    metadata = wait_for_idp()
    context_client, _ = service_token("dc-context-demo", DEV / "auth/context-client-secret", CONTEXT_SCOPES)
    consumer, _ = service_token("dc-consumer-demo", DEV / "consumer/configuration/client-secret", CONSUMER_SCOPES)

    def api(path, token, body=None, key=None):
        return request(CONTROL + "/api/v1" + path + "?facilityId=" + site["facilityId"],
                       token=token, body=body, key=key)

    context = api("/contexts", context_client, body=dict(schemaVersion="1.0", facilityId=site["facilityId"],
        identifier=dict(system="urn:dc:demo:order", value="TEST-ORDER-1001"), subjectRef=None,
        sourceVersion="1", state="ACTIVE"), key="bootstrap-context-v1")
    operator = authorize(metadata, site, automated)
    if api("/review-items", operator)["items"]:
        raise RuntimeError("The E2E demo requires a fresh synthetic facility with no prior raw evidence.")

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
        action = dict(schemaVersion="1.0", expectedVersion=review["expectedVersion"],
                      contextId=context["contextId"], contextVersion=context["contextVersion"],
                      reason="Synthetic source evidence and reference order checked during Build 01 validation.")
        decision_path = "/review-items/" + review["reviewId"] + "/approve"
        try:
            api(decision_path, context_client, body=action, key="service-denial-example")
            raise RuntimeError("A service identity incorrectly performed human technical approval.")
        except HttpRefusal as refusal:
            if refusal.status != 403:
                raise

        if not automated:
            print("Verified synthetic order TEST-ORDER-1001 and derived evidence R=15.0, L=16.00.")
            if input("Type APPROVE to record the technical decision: ") != "APPROVE":
                raise RuntimeError("The technical decision was not approved.")
        approval = api(decision_path, operator, body=action, key=str(uuid.uuid4()))
        event_id = approval["eventId"]
        result_id = approval["resultId"]

        def committed_delivery():
            delivery = api("/deliveries/" + event_id, operator)["deliveries"]
            if len(delivery) != 1 or delivery[0]["destinationId"] != fixture["destinationId"]:
                raise RuntimeError("The approved reference destination is not the only route.")
            if delivery[0]["state"] in ("APPLICATION_REJECTED", "DEAD_LETTER", "UNCERTAIN"):
                raise RuntimeError("Consumer application confirmation failed.")
            return delivery[0]["state"] == "APPLICATION_CONFIRMED"

        until(committed_delivery, "Authenticated consumer application confirmation")
        representation = api(f"/results/{result_id}/revisions/1", consumer)
        observations = representation["observations"]
        if [item["valueOriginal"] for item in observations] != ["15.0", "16.00"] or any(
                item["unitOriginal"] is not None or item["unitProfileDeclared"] != "mmHg" for item in observations):
            raise RuntimeError("The result representation changed source fidelity.")

        consumer_file = (DEV / "consumer/data/synthetic.sqlite").as_uri() + "?mode=ro"

        def consumer_commit():
            with sqlite3.connect(consumer_file, uri=True) as db:
                row = db.execute("""SELECT i.result_id, i.revision, r.commit_ref, o.state
                     FROM inbox i JOIN result_revision r ON r.result_id = i.result_id AND r.revision = i.revision
                     JOIN receipt_outbox o USING (event_id) WHERE i.event_id = ?""", (event_id,)).fetchone()
                return row and row[:2] == (result_id, 1) and len(row[2]) > 0 and row[3] == "SENT"

        until(consumer_commit, "Durable consumer inbox, application commit and receipt")
        print("PASS synthetic TCP → encrypted edge → mTLS ingest → signed parser → human technical approval → signed webhook → durable application receipt.")
    finally:
        stop(edge)


if __name__ == "__main__":
    try:
        main("--automated" in sys.argv)
    except (ValueError, RuntimeError, KeyError, OSError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, (HttpRefusal, RuntimeError)) else type(error).__name__
        raise SystemExit("Synthetic end-to-end verification failed. " + message) from None
