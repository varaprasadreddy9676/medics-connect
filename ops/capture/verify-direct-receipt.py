"""Reconcile a synthetic browser receipt with the local and cloud journals."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from uuid import UUID


def canonical_id(value):
    parsed = UUID(value)
    if parsed.int == 0 or str(parsed) != value:
        raise ValueError("The synthetic proof contains a noncanonical identifier.")
    return str(parsed)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition):
    if not condition:
        raise ValueError("The direct capture receipt did not reconcile with both durable journals.")


if (len(sys.argv) < 6 or sys.argv[3] not in ("save", "reject") or sys.argv[4] != "--" or
        os.environ.get("COMPOSE_PROJECT_NAME") != "device-connect-capture-smoke" or
        os.environ.get("DC_HIS_CAPTURE_DIRECT_FIXTURE") != "1"):
    raise SystemExit("Run this verifier only through the disposable direct capture fixture.")

manifest = json.loads(Path(sys.argv[1]).read_text())
fixture = json.loads(Path(".dev/capture/direct/fixture.json").read_text())
require(manifest["schemaVersion"] == "2.0" and manifest["revision"] == 1)
tenant, facility, destination, event, result, command, raw = (
    canonical_id(manifest[name]) for name in
    ("tenantId", "facilityId", "destinationId", "eventId", "resultId", "commandId", "rawId")
)
route = canonical_id(fixture["routeId"])
receipt = canonical_id(sys.argv[2])
reject = sys.argv[3] == "reject"
outcome = "APPLICATION_REJECTED" if reject else "APPLICATION_CONFIRMED"
rejection_code = "TARGET_REJECTED" if reject else None
require((tenant, facility, destination) == tuple(fixture[name] for name in ("tenantId", "facilityId", "destinationId")))

state = Path(".dev/capture/direct/state/consumer.sqlite").absolute()
require(state.is_file() and not state.is_symlink())
with sqlite3.connect(state.as_uri() + "?mode=ro", uri=True, timeout=3) as local:
    local_rows = local.execute("""
        SELECT i.result_id,i.revision,r.representation_sha256,a.external_commit_id,p.attempt_id,p.receipt_id,
            p.exact_proof,p.cloud_acceptance_id,p.state,r.representation,a.receipt_id,x.receipt_id,x.rejection_code
        FROM capture_inbox i
        JOIN capture_receipt_outbox p USING(event_id)
        JOIN capture_revision r USING(result_id,revision)
        LEFT JOIN capture_application a USING(event_id)
        LEFT JOIN capture_rejection x USING(event_id)
        WHERE i.event_id=?
        """, (event,)).fetchall()
require(len(local_rows) == 1)
(local_result, local_revision, local_digest, commit, attempt, local_receipt, proof, accepted, state_name, body,
 saved_receipt, rejected_receipt, local_reason) = local_rows[0]
require((local_result, local_revision, local_digest, local_receipt, state_name) ==
        (result, 1, manifest["representationSha256"], receipt, "SENT") and digest(body) == local_digest)
if reject:
    require((saved_receipt, commit, rejected_receipt, local_reason) == (None, None, receipt, rejection_code))
else:
    require((saved_receipt, rejected_receipt, local_reason) == (receipt, None, None))
    commit = canonical_id(commit)
attempt, accepted = map(canonical_id, (attempt, accepted))
proof_body = json.loads(base64.b64decode(json.loads(proof)["bodyBase64"], validate=True))
require(proof_body["type"] == f"DIRECT_CAPTURE_{outcome}" and
        proof_body.get("rejectionCode") == rejection_code and proof_body.get("externalCommitId") == commit)
require((proof_body["tenantId"], proof_body["facilityId"], proof_body["destinationId"], proof_body["routeId"],
         proof_body["eventId"], proof_body["resultId"], proof_body["revision"], proof_body["representationSha256"],
         proof_body["attemptId"], proof_body["applicationReceiptId"]) ==
        (tenant, facility, destination, route, event, result, 1, local_digest, attempt, receipt))

# Only normalized, nonempty UUIDs enter this scoped, read-only query.
sql = f"""BEGIN READ ONLY;
SET LOCAL statement_timeout='5s';
SET LOCAL dc.tenant_id='{tenant}';
SET LOCAL dc.facility_id='{facility}';
SELECT json_build_object(
    'state',q.state,'routeId',q.route_id,'resultId',e.result_id,'revision',e.revision,
    'representationSha256',r.representation_sha256,'commandId',c.command_id,'rawId',r.raw_id,
    'receiptId',p.receipt_id,'attemptId',p.attempt_id,'externalCommitId',p.external_commit_id,
    'cloudAcceptanceId',p.cloud_acceptance_id,'proofSha256',p.evidence_sha256,
    'receiptOutcome',p.outcome,'rejectionCode',p.rejection_code)
FROM dc.capture_direct_delivery q
JOIN dc.capture_direct_receipt p USING(tenant_id,facility_id,destination_id,event_id)
JOIN dc.capture_result_event e USING(tenant_id,facility_id,destination_id,event_id)
JOIN dc.capture_result_revision r USING(tenant_id,facility_id,destination_id,result_id,revision)
JOIN dc.captured_raw c ON (c.tenant_id,c.facility_id,c.raw_id)=(r.tenant_id,r.facility_id,r.raw_id)
WHERE q.tenant_id='{tenant}' AND q.facility_id='{facility}' AND q.destination_id='{destination}' AND q.event_id='{event}';
ROLLBACK;
"""
cloud = subprocess.run([*sys.argv[5:], "exec", "-T", "postgres", "psql", "--no-psqlrc", "-qAt",
                        "-v", "ON_ERROR_STOP=1", "-U", "dc_migrator", "-d", "device_connect"],
                       input=sql, text=True, check=True, capture_output=True, timeout=15)
require(json.loads(cloud.stdout) == {
    "state": outcome, "routeId": route, "resultId": result, "revision": 1,
    "representationSha256": local_digest, "commandId": command, "rawId": raw,
    "receiptId": receipt, "attemptId": attempt, "externalCommitId": commit,
    "cloudAcceptanceId": accepted, "proofSha256": digest(proof), "receiptOutcome": outcome,
    "rejectionCode": rejection_code,
})
print(f"PASS direct browser {sys.argv[3]} reconciled the original capture and signed application receipt in both journals.")
