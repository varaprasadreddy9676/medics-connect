#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# == 0 ]] || { echo 'Usage: ./scripts/test-reference-load.sh' >&2; exit 2; }
[[ -f .dev/fixture.json && -f .dev/pki/gateway-b.pem && -f .dev/pki/gateway-b.key ]] ||
    { echo 'Bootstrap and seed the disposable synthetic deployment first.' >&2; exit 2; }
python3 - <<'PY'
import base64
import hashlib
import json
import ssl
import statistics
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

from sys import path
path.insert(0, str(Path("ops").resolve()))
from local_http import NoRedirect

base = "https://127.0.0.1:8443/api/v1/edge"
fixture = json.loads(Path(".dev/fixture.json").read_text())
context = ssl.create_default_context(cafile=".dev/pki/tls-ca.pem")
context.load_cert_chain(".dev/pki/gateway-b.pem", ".dev/pki/gateway-b.key")
opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=context))
started = time.monotonic()
rate_limited = 0

def call(endpoint, expected_status, value=None):
    global rate_limited
    request = Request(base + endpoint, json.dumps(value).encode() if value is not None else None,
                      {"Content-Type": "application/json", "Accept": "application/json"})
    for attempt in range(4):
        if time.monotonic() - started > 90:
            raise RuntimeError("The reference load exceeded its 90-second deadline.")
        try:
            with opener.open(request, timeout=4) as response:
                if response.status != expected_status:
                    raise RuntimeError(f"Unexpected ingress status {response.status}.")
                payload = response.read(4097)
                if len(payload) > 4096:
                    raise RuntimeError("Reference response exceeds its bound.")
                return json.loads(payload)
        except HTTPError as error:
            with error:
                wait = error.headers.get("Retry-After", "")
                if error.code != 429 or attempt >= 3 or not wait.isascii() or not wait.isdecimal():
                    raise RuntimeError(f"Unexpected or unbounded HTTP refusal {error.code}.") from None
                delay = int(wait)
                if not 1 <= delay <= 3:
                    raise RuntimeError("Ingress rate-limit delay exceeds the reference bounds.") from None
            rate_limited += 1
            time.sleep(delay)
    raise RuntimeError("The reference load exhausted its bounded attempts.")

assignments = call("/assignments", 200)
expected_gateway = next(site["gatewayId"] for site in fixture["sites"] if site["label"] == "b")
if len(assignments) != 1 or assignments[0]["gatewayId"] != expected_gateway or assignments[0]["expectedSequence"] != "1":
    raise RuntimeError("Use a fresh synthetic tenant-B lane with sequence 1.")
assignment = assignments[0]
envelopes = []
receipts = []
timings = []
epoch = str(uuid.uuid4())
for sequence in range(1, 33):
    mid = f"SIM-LOAD-{sequence:04d}"
    payload = f"DC1|MID={mid}|CTX=TEST-LOAD-HELD|R=15.0|L=16.00\n".encode("ascii")
    body = {key: assignment[key] for key in ("gatewayId", "assignmentId", "generation", "deviceId", "profileLockSha256")}
    body.update(schemaVersion="1.0", rawId=str(uuid.uuid4()), connectionEpoch=epoch, sequence=str(sequence),
                receivedAtUtc=datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                protocol="dc.sim.line.v1", mediaType="text/plain", sourceMessageId=mid, byteLength=len(payload),
                payloadSha256=hashlib.sha256(payload).hexdigest(), payloadBase64=base64.b64encode(payload).decode())
    tick = time.monotonic()
    receipt = call("/raw-records", 201, body)
    timings.append((time.monotonic() - tick) * 1000)
    if receipt.get("status") != "DURABLE_RECEIVED" or any(
        receipt.get(name) != body[name] for name in
        ("rawId", "assignmentId", "generation", "sequence", "payloadSha256", "profileLockSha256", "byteLength")
    ):
        raise RuntimeError("The receipt does not agree with the submitted exact evidence.")
    envelopes.append(body)
    receipts.append(receipt)

for body, receipt in zip(envelopes, receipts, strict=True):
    if call("/raw-records", 200, body) != receipt or call("/raw-records/" + body["rawId"] + "/receipt", 200) != receipt:
        raise RuntimeError("Exact retry or receipt lookup diverged from the durable commit.")
if call("/assignments", 200)[0]["expectedSequence"] != "33":
    raise RuntimeError("The ingress lane did not advance by exactly the new records.")
print(f"PASS 32 sequential new mTLS receipts, 32 exact retries, and 32 receipt lookups "
      f"over {time.monotonic() - started:.2f}s. POST median {statistics.median(timings):.0f} ms; "
      f"maximum {max(timings):.0f} ms; rate-limit responses honored: {rate_limited}.")
PY
