"""Check exact production evidence queries against a disposable HIS capture."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from uuid import UUID


ROOT = Path(__file__).resolve().parents[1]
WINDOW = r"""
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SET LOCAL TIME ZONE 'UTC';
SELECT set_config('dc.tenant_id', :'tenant', true) AS tenant_scope,
       set_config('dc.facility_id', :'facility', true) AS facility_scope
\gset
SELECT json_build_object(
    'assignment', lane.assignment_id, 'generation', lane.generation,
    'window_start', raw.received_at, 'window_end', raw.received_at + interval '1 millisecond'
)
FROM dc.captured_raw raw
JOIN dc.raw_evidence_identity lane USING (tenant_id,facility_id,raw_id)
WHERE raw.tenant_id=:'tenant'::uuid AND raw.facility_id=:'facility'::uuid AND raw.raw_id=:'raw'::uuid
    AND lane.protocol='CAPTURE_V2';
ROLLBACK;
"""


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def canonical_id(value):
    parsed = UUID(value)
    require(parsed.int and str(parsed) == value, "The synthetic evidence fixture requires canonical UUIDs.")
    return value


def main():
    require(len(sys.argv) >= 8 and
            os.environ.get("COMPOSE_PROJECT_NAME") == "device-connect-capture-smoke",
            "Use the protected evidence checker only from the disposable capture stack.")
    route, manifest_path, route_id, decision, receipt_id = sys.argv[1:6]
    require(route in ("direct", "relay") and decision in ("save", "reject") and
            os.environ.get(f"DC_HIS_CAPTURE_{route.upper()}_FIXTURE") == "1" and
            (route == "direct" or decision == "save"), "Use an opted-in fixture and its expected outcome.")
    command_start = 6
    snapshot = None
    if sys.argv[command_start] == "--snapshot":
        require(route == "direct" and decision == "save" and len(sys.argv) >= 10,
                "Only a confirmed disposable direct capture can produce a restore comparison.")
        snapshot = Path(sys.argv[7])
        command_start += 2
    require(sys.argv[command_start] == "--" and len(sys.argv) > command_start + 1,
            "Supply the disposable PostgreSQL command.")
    receipt = canonical_id(receipt_id)
    with Path(manifest_path).open("rb") as source:
        data = source.read(4097)
    require(len(data) <= 4096, "The disposable publication manifest exceeds its size limit.")
    manifest = json.loads(data)
    require(manifest["schemaVersion"] == "2.0" and manifest["revision"] == 1,
            "A single original synthetic capture publication is required.")
    tenant, facility, raw, event = (canonical_id(manifest[key]) for key in ("tenantId", "facilityId", "rawId", "eventId"))
    variables = {"tenant": tenant, "facility": facility, "route": canonical_id(route_id),
                 "raw": raw, "event": event, "route_kind": route}

    def query(sql, bindings):
        command = sys.argv[command_start + 1:]
        for key, value in bindings.items():
            command += ["-v", f"{key}={value}"]
        result = subprocess.run(command, input=sql, text=True, capture_output=True, timeout=15)
        require(result.returncode == 0, f"The {route} disposable database refused the evidence SQL.")
        return result.stdout

    spec = importlib.util.spec_from_file_location("pilot", ROOT / "production/verify-pilot.py")
    pilot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pilot)
    window = json.loads(query(WINDOW, variables))
    measurement = json.loads(query(pilot.route_query("pilot-load.sql", route), {**variables, **window}))
    receipt_sql = pilot.route_query("pilot-restore-evidence.sql", route)
    pending_sql = pilot.route_query("pilot-restore-pending.sql", route) if snapshot is not None else ""
    rows = query(receipt_sql + "\n" + pending_sql + "\nROLLBACK;\n", variables).splitlines()
    if snapshot is not None:
        require(len(rows) == 2, "A restore comparison requires one confirmed receipt and one pending-work summary.")
    else:
        require(len(rows) <= 1, "The exact receipt query returned multiple rows.")
    receipt_evidence = rows[0] if rows else ""
    confirmed = decision == "save"
    require(measurement["routeEnabled"] is True and measurement["windowEnded"] is True and
            measurement["capturedCount"] == 1 and measurement["confirmedCount"] == int(confirmed) and
            measurement["missingOrUnconfirmedCount"] == int(not confirmed) and measurement["multipleEventCount"] == 0 and
            measurement["invalidTimingCount"] == 0, "The load query did not classify the exact original capture.")
    latencies = tuple(measurement[key] for key in ("p50ReceiptMs", "p95ReceiptMs", "p99ReceiptMs", "maxReceiptMs"))
    if confirmed:
        evidence = json.loads(receipt_evidence)
        require(evidence["eventId"] == event and evidence["rawId"] == raw and evidence["applicationReceiptId"] == receipt and
                evidence["representationSha256"] == manifest["representationSha256"] and
                type(latencies[0]) is int and latencies[0] >= 0 and len(set(latencies)) == 1,
                "The production evidence SQL did not recover the exact receipt and coherent latency.")
    else:
        require(not receipt_evidence and all(value is None for value in latencies),
                "A rejected receipt must not become confirmed recovery or load evidence.")
    if snapshot is not None:
        pending = json.loads(rows[1])
        with snapshot.open("x", encoding="utf-8") as output:
            json.dump({"receipt": evidence, "pending": pending}, output, sort_keys=True)
    print(f"PASS {route} production evidence queries classified the exact disposable {decision}.")


if __name__ == "__main__":
    main()
