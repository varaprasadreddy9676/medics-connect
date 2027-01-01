"""Drive pinned local mTLS ingress under a bounded sustained and burst workload."""
import argparse
import base64
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import http.client
import json
import math
from pathlib import Path
import re
import ssl
from threading import Barrier, BrokenBarrierError, Event, Semaphore
import time
import uuid

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--seconds", type=int, default=1800)
parser.add_argument("--per-second", type=int, default=100)
parser.add_argument("--burst-seconds", type=int, default=60)
parser.add_argument("--burst-per-second", type=int, default=300)
parser.add_argument("--report", type=Path, required=True)
args = parser.parse_args()
if not 1 <= args.seconds <= 86400 or not 1 <= args.per_second <= 300 or not 0 <= args.burst_seconds <= 60 or not 1 <= args.burst_per_second <= 300:
    parser.error("Use 1–86,400 sustained seconds, at most 60 burst seconds, and rates between 1 and 300/s.")

dev = Path(".dev")
fixture = json.loads((dev / "scale/inventory.json").read_text())
if fixture.get("syntheticOnly") is not True or not 1 <= len(fixture["gateways"]) <= 100:
    raise SystemExit("Invalid disposable scale inventory.")
for gateway in fixture["gateways"]:
    if re.fullmatch(r"gw-\d{3}", gateway["folder"]) is None:
        raise SystemExit("Invalid synthetic gateway inventory path.")
    for key in ("gatewayId", "tenantId", "facilityId"):
        if str(uuid.UUID(gateway[key])) != gateway[key]:
            raise SystemExit("Invalid synthetic gateway identity.")
    if not 1 <= len(gateway["lanes"]) <= 10:
        raise SystemExit("Invalid synthetic device count.")

cancel = Event()
host, port = "127.0.0.1", 8443
root = dev / "pki/tls-ca.pem"
warmup_capacity = Semaphore(10)
start = None


def start_measured_window():
    global start
    start = time.monotonic() + 1


warmup = Barrier(len(fixture["gateways"]) + 1, action=start_measured_window, timeout=75)


def call(connection, method, path, value, expected, counters):
    body = json.dumps(value, separators=(",", ":")).encode() if value is not None else None
    for attempt in range(4):
        connection.request(method, "/api/v1/edge" + path, body=body,
                           headers={"Accept": "application/json", "Content-Type": "application/json"})
        response = connection.getresponse()
        payload = response.read(65537)
        if len(payload) > 65536:
            raise RuntimeError("A synthetic response exceeded its bound.")
        if response.status == expected:
            return json.loads(payload)
        retry = response.getheader("Retry-After") or ""
        if response.status != 429 or attempt == 3 or retry not in {"1", "2", "3"}:
            try:
                code = json.loads(payload).get("code")
            except (ValueError, AttributeError):
                code = None
            safe_code = code if isinstance(code, str) and re.fullmatch(r"[A-Z0-9_]{1,64}", code) else "UNAVAILABLE"
            raise RuntimeError(f"Synthetic {method} response HTTP {response.status} ({safe_code}).")
        counters["rateLimited"] += 1
        if cancel.wait(int(retry)):
            raise RuntimeError("Cancelled synthetic lane.")


def prove_receipt(receipt, submitted):
    fields = ("rawId", "assignmentId", "generation", "sequence", "payloadSha256", "profileLockSha256", "byteLength")
    if receipt.get("status") != "DURABLE_RECEIVED" or any(receipt.get(key) != submitted[key] for key in fields):
        raise RuntimeError("Durable receipt diverged from exact synthetic evidence.")


def run_gateway(args_for_gateway):
    gateway, offset = args_for_gateway
    lanes = {lane["assignmentId"]: lane["deviceId"] for lane in gateway["lanes"]}
    order = list(lanes)
    sequence = dict.fromkeys(order, 1)
    counters = Counter()
    histograms = {key: Counter() for key in ("sustainedMs", "burstMs", "receiptReadMs")}
    cert_dir = dev / "scale" / gateway["folder"]
    tls = ssl.create_default_context(cafile=root)
    tls.load_cert_chain(cert_dir / "client.pem", cert_dir / "client.key")
    connection = http.client.HTTPSConnection(host, port, timeout=5, context=tls)
    gateway_count = len(fixture["gateways"])
    epoch = str(uuid.uuid4())
    prior = None
    sample = 0
    try:
        # Bring all exact mTLS identities online before starting the measured window.
        # Bound initial connection work so provisioning can be measured separately from ingress.
        with warmup_capacity:
            if cancel.is_set():
                return counters, histograms
            assignments = call(connection, "GET", "/assignments", None, 200, counters)
            if len(assignments) != len(lanes) or any(lanes.get(row["assignmentId"]) != row["deviceId"] or
                    row["gatewayId"] != gateway["gatewayId"] or row["expectedSequence"] != "1" or
                    row["profileLockSha256"] != gateway["profileLockSha256"] for row in assignments):
                raise RuntimeError("Scale fixture must start on the intended independent fresh lane.")
        try:
            warmup.wait()
        except BrokenBarrierError:
            if cancel.is_set():
                return counters, histograms
            raise RuntimeError("The synthetic mTLS gateway warm-up exceeded its bound.") from None

        for duration, rate, phase, phase_start in (
            (args.seconds, args.per_second, "sustained", start),
            (args.burst_seconds, args.burst_per_second, "burst", start + args.seconds),
        ):
            end = phase_start + duration
            for position in range(offset, duration * rate, gateway_count):
                scheduled = phase_start + position / rate
                if cancel.wait(max(0, scheduled - time.monotonic())):
                    return counters, histograms
                if time.monotonic() > end:
                    counters[phase + "ScheduleMisses"] += 1
                    continue

                assignment = order[sample % len(order)]
                sample += 1
                raw = str(uuid.uuid4())
                mid = "LOAD-" + raw.replace("-", "").upper()
                exact = f"DC1|MID={mid}|CTX=TEST-SCALE-HELD|R=15.0|L=16.00\n".encode("ascii")
                envelope = {
                    "schemaVersion": "1.0", "rawId": raw, "connectionEpoch": epoch,
                    "gatewayId": gateway["gatewayId"], "deviceId": lanes[assignment],
                    "assignmentId": assignment, "generation": "1", "sequence": str(sequence[assignment]),
                    "receivedAtUtc": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                    "protocol": "dc.sim.line.v1", "mediaType": "text/plain", "sourceMessageId": mid, "byteLength": len(exact),
                    "payloadSha256": hashlib.sha256(exact).hexdigest(), "payloadBase64": base64.b64encode(exact).decode("ascii"),
                    "profileLockSha256": gateway["profileLockSha256"],
                }
                tick = time.monotonic()
                receipt = call(connection, "POST", "/raw-records", envelope, 201, counters)
                histograms[phase + "Ms"][math.ceil((time.monotonic() - tick) * 1000)] += 1
                prove_receipt(receipt, envelope)
                counters[phase + "Committed"] += 1
                sequence[assignment] += 1
                prior = envelope, receipt

                if sample % 100 == 1:
                    tick = time.monotonic()
                    if call(connection, "GET", f"/raw-records/{raw}/receipt", None, 200, counters) != receipt:
                        raise RuntimeError("Indexed receipt lookup does not match the durable receipt.")
                    histograms["receiptReadMs"][math.ceil((time.monotonic() - tick) * 1000)] += 1

        if prior and call(connection, "POST", "/raw-records", prior[0], 200, counters) != prior[1]:
            raise RuntimeError("Final exact retry produced a different durable receipt.")
        final = call(connection, "GET", "/assignments", None, 200, counters)
        if {row["assignmentId"]: int(row["expectedSequence"]) for row in final} != sequence:
            raise RuntimeError("Final durable lane position does not match the client receipt count.")
        return counters, histograms
    except BaseException:
        cancel.set()
        warmup.abort()
        raise
    finally:
        connection.close()


def distribution(samples):
    total = sum(samples.values())
    if total == 0:
        return {"samples": 0}
    targets = [math.ceil(q * total) for q in (.5, .95, .99)]
    quantiles = []
    seen = 0
    for duration, count in sorted(samples.items()):
        seen += count
        while targets and seen >= targets[0]:
            quantiles.append(duration)
            targets.pop(0)
    return dict(zip(("samples", "p50", "p95", "p99", "max"), (total, *quantiles, max(samples)), strict=True))


total = Counter()
distributions = {key: Counter() for key in ("sustainedMs", "burstMs", "receiptReadMs")}
with ThreadPoolExecutor(max_workers=len(fixture["gateways"])) as pool:
    lanes = pool.map(run_gateway, ((gateway, index) for index, gateway in enumerate(fixture["gateways"])))
    try:
        warmup.wait()
    except BrokenBarrierError:
        # Collect the worker that reported the underlying connection or warm-up failure.
        pass
    for counts, timing in lanes:
        total.update(counts)
        for key, distribution_counts in timing.items():
            distributions[key].update(distribution_counts)

report = {
    "gateways": len(fixture["gateways"]), "tenants": fixture["tenants"],
    "devices": sum(len(gateway["lanes"]) for gateway in fixture["gateways"]),
    "sustained": {"seconds": args.seconds, "targetPerSecond": args.per_second},
    "burst": {"seconds": args.burst_seconds, "targetPerSecond": args.burst_per_second},
    "counts": dict(total),
    "clientRoundTrip": {name: distribution(histogram) for name, histogram in distributions.items()},
}
with args.report.open("x") as output:
    json.dump(report, output, indent=2)
    output.write("\n")
print(json.dumps(report, separators=(",", ":")))
if total["sustainedCommitted"] != args.seconds * args.per_second or total["burstCommitted"] != args.burst_seconds * args.burst_per_second:
    raise SystemExit("Synthetic workload did not reach its configured schedule.")
