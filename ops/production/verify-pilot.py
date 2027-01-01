#!/usr/bin/env python3
"""Check the private pilot deployment, with optional running images and PostgreSQL evidence."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from uuid import UUID
import re
import subprocess
import sys


HERE = Path(__file__).resolve().parent
LEDGER_QUERY = """
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
SELECT json_build_object(
    'database', current_database(),
    'tls', COALESCE((SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()), false),
    'migrations', (SELECT COALESCE(json_object_agg(name, sha256), '{}'::json) FROM public.dc_schema_migration)
);
ROLLBACK;
"""


CONTAINER_PROJECTION = (
    '{"id":{{json .Id}},"project":{{json (index .Config.Labels "com.docker.compose.project")}},'
    '"service":{{json (index .Config.Labels "com.docker.compose.service")}},'
    '"oneOff":{{json (index .Config.Labels "com.docker.compose.oneoff")}},'
    '"reference":{{json .Config.Image}},"imageId":{{json .Image}},"state":{{json .State.Status}},'
    '"startedAt":{{json .State.StartedAt}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}}'
)


IMAGE_PROJECTION = '{"id":{{json .Id}},"sourceRevision":{{json (index .Config.Labels "org.opencontainers.image.revision")}}}'


class CheckFailed(Exception):
    pass


def run(args, message, *, input_text=None, env=None):
    try:
        result = subprocess.run(args, input=input_text, capture_output=True, text=True,
                                check=False, timeout=25, env=env)
    except (OSError, subprocess.TimeoutExpired):
        raise CheckFailed(message) from None
    if result.returncode:
        raise CheckFailed(message)
    return result.stdout


def check_deployment(args):
    compose = [args.compose_executable] if args.compose_executable else ["docker", "compose"]
    files = ["compose.yaml", "compose.capture.yaml", f"compose.{args.route}.yaml"]
    if args.enrollment:
        files.append("compose.enrollment.yaml")
    command = [*compose, "--env-file", str(args.site_env.resolve())]
    for name in files:
        command += ["-f", str(HERE / name)]
    plan = run([*command, "config", "--format", "json"],
               "Could not render the selected private Compose profiles.")
    run([sys.executable, "-B", str(HERE / "verify-plan.py")],
        "The resolved Compose model was refused by the private deployment guard.", input_text=plan)

    model = json.loads(plan)
    route_service = {"direct": "dispatcher", "relay": "relay"}[args.route]
    expected = {"ingress", "control", "capture_worker", route_service}
    if args.enrollment:
        expected.add("enrollment")
    if set(model["services"]) != expected:
        raise CheckFailed("The resolved model did not include the selected site roles.")
    print(f"PASS private {args.route} Compose profile and runtime guard.")
    return {name: model["services"][name]["image"] for name in sorted(expected)}


def check_operator_image(env_file, compose_executable=None):
    compose = [compose_executable] if compose_executable else ["docker", "compose"]
    model = json.loads(run([*compose, "--env-file", str(env_file.resolve()), "-f",
                            str(HERE / "compose.operator.yaml"), "config", "--format", "json"],
                           "Could not render the standalone operator Compose profile."))
    services = model["services"]
    if set(services) != {"operator"} or "build" in services["operator"]:
        raise CheckFailed("The operator project must resolve to one published image service.")
    reference = services["operator"]["image"]
    if not re.fullmatch(r"[^@\s]+@sha256:[a-f0-9]{64}", reference):
        raise CheckFailed("The operator image must use an approved immutable digest.")
    return {"operator": reference}


def write_private_json(path, record):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        json.dump(record, output, indent=2, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())


def check_running_images(project, expected, expected_revision=None):
    def project_containers():
        output = run(["docker", "container", "ls", "--all", "--no-trunc",
                      "--filter", f"label=com.docker.compose.project={project}", "--format", "{{.ID}}"],
                     "Could not list the selected Compose project's containers.")
        ids = output.splitlines()
        if len(ids) != len(expected) or len(set(ids)) != len(ids) or any(
                not re.fullmatch(r"[a-f0-9]{64}", container_id) for container_id in ids):
            raise CheckFailed("The running project must contain exactly one container per selected service.")
        return sorted(ids)

    def inspect(ids):
        output = run(["docker", "container", "inspect", "--format", CONTAINER_PROJECTION, *ids],
                     "Could not inspect the selected project's containers.")
        records = [json.loads(line) for line in output.splitlines()]
        if [record["id"] for record in records] != ids:
            raise CheckFailed("The inspected containers differ from the selected project.")
        return records

    ids = project_containers()
    original = inspect(ids)
    running = {}
    for record in original:
        service = record["service"]
        if record["project"] != project or record["oneOff"].lower() != "false" or (
                service not in expected or service in running):
            raise CheckFailed("The running project contains an unexpected or duplicate service.")
        if record["state"] != "running" or record["health"] not in (None, "healthy"):
            raise CheckFailed(f"The container for {service} is stopped or has a nonhealthy Docker health check.")
        reference = expected[service]
        if record["reference"] != reference or not re.fullmatch(r"sha256:[a-f0-9]{64}", record["imageId"]):
            raise CheckFailed(f"The running container for {service} does not use its configured image reference.")
        image = json.loads(run(["docker", "image", "inspect", "--format", IMAGE_PROJECTION, reference],
                               f"Could not read the local configured image for {service}."))
        if record["imageId"] != image["id"]:
            raise CheckFailed(f"The running image ID for {service} differs from its configured digest.")
        revision = image["sourceRevision"] or ""
        if expected_revision and revision != expected_revision:
            raise CheckFailed(f"The image for {service} does not match the expected source revision.")
        running[service] = {"imageReference": reference, "imageId": image["id"], "state": record["state"],
                            "dockerHealth": record["health"]}
        if re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", revision):
            running[service]["sourceRevision"] = revision

    if project_containers() != ids or inspect(ids) != original:
        raise CheckFailed("The running containers changed during verification. Repeat with a stable deployment.")
    print(f"PASS all {len(running)} running service images match their configured digests.")
    return running


def check_migrations(args):
    service = args.pg_service
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,80}", service):
        raise CheckFailed("Select a named PostgreSQL maintenance service.")
    expected = json.loads(run([sys.executable, "-B", str(HERE.parent / "migration-batch.py"),
                               f"--private-{args.route}", "--manifest"],
                              "Could not read the checked-in migration manifest."))
    environment = {**os.environ, "PGCONNECT_TIMEOUT": "5"}
    payload = run(["psql", "-X", "--no-password", "--quiet", "--tuples-only", "--no-align",
                   "-v", "ON_ERROR_STOP=1", f"service={service} sslmode=verify-full", "--command", LEDGER_QUERY],
                  "Could not read the migration ledger through the approved PostgreSQL service.", env=environment)
    ledger = json.loads(payload)
    if ledger["database"] != "device_connect" or ledger["tls"] is not True:
        raise CheckFailed("The maintenance connection requires TLS to the dedicated device_connect database.")
    applied = ledger["migrations"]
    missing = [name for name in expected if name not in applied]
    different = [name for name, digest in expected.items() if name in applied and applied[name] != digest]
    if missing:
        print("Missing migration files: " + ", ".join(missing), file=sys.stderr)
    if different:
        print("Recorded checksum differs: " + ", ".join(different), file=sys.stderr)
    if missing or different:
        raise CheckFailed("The selected deployment does not have its exact required migrations.")
    print(f"PASS all {len(expected)} required migrations match the installed checksum ledger.")


def route_query(file, route):
    # The route changes a checked-in query block. Site identifiers remain psql-quoted variables.
    template = (HERE / file).read_text(encoding="utf-8")
    prefix, blocks = template.split("-- BEGIN DIRECT\n", 1)
    direct, blocks = blocks.split("-- BEGIN RELAY\n", 1)
    relay, suffix = blocks.split("-- END ROUTE\n", 1)
    return prefix + (direct if route == "direct" else relay) + suffix


def read_selector(path):
    with path.open("rb") as stream:
        data = stream.read(4097)
    if len(data) > 4096:
        raise CheckFailed("The approved selector exceeds its allowed size.")
    return json.loads(data)


def scoped_identities(selector, names):
    identities = {}
    for name in names:
        value = selector[name]
        parsed = UUID(value)
        if not parsed.int or str(parsed) != value:
            raise CheckFailed("Use canonical, nonzero UUIDs in the approved selector.")
        identities[name] = value
    return identities


def run_site_query(args, variables, query):
    command = ["psql", "-X", "--no-password", "--quiet", "--tuples-only", "--no-align", "-v", "ON_ERROR_STOP=1"]
    for name, value in variables.items():
        command += ["-v", f"{name}={value}"]
    command += [f"service={args.pg_service} sslmode=verify-full", "--file", "-"]
    return run(command, "Could not read the selected PostgreSQL evidence.",
               input_text=query, env={**os.environ, "PGCONNECT_TIMEOUT": "5"})


def check_restore_evidence(args):
    identities = scoped_identities(read_selector(args.event_scope), ("tenantId", "facilityId", "routeId", "eventId"))

    variables = {"tenant": identities["tenantId"], "facility": identities["facilityId"],
                 "route": identities["routeId"], "event": identities["eventId"],
                 "route_kind": args.route}
    queries = [route_query("pilot-restore-evidence.sql", args.route)]
    if args.pending_work:
        queries.append(route_query("pilot-restore-pending.sql", args.route))
    queries.append("ROLLBACK;\n")
    output = run_site_query(args, variables, "\n".join(queries))
    if not output.strip() or len(output) > 8192:
        raise CheckFailed("The selected scope does not contain one exact confirmed application receipt.")
    rows = output.splitlines()
    if len(rows) != (2 if args.pending_work else 1):
        raise CheckFailed("The selected evidence did not return its exact expected records.")
    evidence = json.loads(rows[0])
    if args.pending_work:
        pending = json.loads(rows[1])
        expected = {"captureParser", "captureCommand", "legacyParser", "legacyDelivery",
                    "ownershipGrant", "assignmentFence", "selectedRoute"}
        if set(pending) != expected or not all(
            type(item.get("rowCount")) is int and item["rowCount"] >= 0 and
            re.fullmatch(r"[a-f0-9]{64}", item.get("sha256", "")) for item in pending.values()
        ):
            raise CheckFailed("Pending-work evidence came back incomplete.")
        evidence["pendingWork"] = pending
    if (any(evidence[name] != value for name, value in identities.items()) or evidence["route"] != args.route or
            evidence["outcome"] != "APPLICATION_CONFIRMED"):
        raise CheckFailed("The recovered evidence does not match the selected event and route.")
    if args.export_evidence:
        write_private_json(args.export_evidence, evidence)
        print("PASS saved the selected capture and receipt digests to a new protected file.")
    else:
        with args.compare_evidence.open("rb") as original:
            reference = original.read(8193)
        if len(reference) > 8192:
            raise CheckFailed("The saved recovery evidence exceeds its allowed size.")
        saved = json.loads(reference)
        if not isinstance(saved, dict):
            raise CheckFailed("The saved recovery evidence is invalid.")
        observed_receipt = {name: value for name, value in evidence.items() if name != "pendingWork"}
        saved_pending = saved.pop("pendingWork", None)
        if saved != observed_receipt:
            raise CheckFailed("The restored event or receipt evidence differs from the saved reference.")
        if args.pending_work != (saved_pending is not None):
            raise CheckFailed("Use the same pending-work mode as the saved reference.")
        if args.pending_work:
            if not isinstance(saved_pending, dict) or saved_pending.keys() != pending.keys():
                raise CheckFailed("The saved pending-work groups are incomplete.")
            changed = sorted(group for group in pending if pending[group] != saved_pending[group])
            if changed:
                raise CheckFailed("Restored pending-work evidence differs in " + ", ".join(changed) + ".")
            print("PASS all scoped pending-work groups match the saved reference.")
        print("PASS the selected restored capture and exact application receipt match the saved reference.")


def load_window(start, end):
    if not all(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value)
               for value in (start, end)):
        raise CheckFailed("Use UTC load window endpoints in YYYY-MM-DDTHH:MM:SSZ format.")
    length = datetime.fromisoformat(end.replace("Z", "+00:00")) - datetime.fromisoformat(start.replace("Z", "+00:00"))
    if not timedelta(0) < length <= timedelta(days=1):
        raise CheckFailed("Select a positive pilot load window of at most one day.")
    return int(length.total_seconds())


def check_load_evidence(args):
    selector = read_selector(args.load_scope)
    identities = scoped_identities(selector, ("tenantId", "facilityId", "routeId", "assignmentId"))
    generation, expected, target = (selector[name] for name in ("generation", "expectedCaptures", "maxP95ReceiptMs"))
    if any(type(value) is not int or value <= 0 for value in (generation, expected, target)) or (
            generation > 2**63 - 1 or expected > 2**31 - 1 or target > 86_400_000):
        raise CheckFailed("Supply a positive assignment generation, capture count and p95 limit in milliseconds.")
    start, end = selector["windowStartUtc"], selector["windowEndUtc"]
    seconds = load_window(start, end)
    variables = {"tenant": identities["tenantId"], "facility": identities["facilityId"], "route": identities["routeId"],
                 "assignment": identities["assignmentId"], "generation": generation,
                 "window_start": start, "window_end": end}
    output = run_site_query(args, variables, route_query("pilot-load.sql", args.route))
    measured = json.loads(output)
    if measured["routeEnabled"] is not True or measured["windowEnded"] is not True:
        raise CheckFailed("The selected route is unavailable or the selected load window has not ended.")
    complete = measured["capturedCount"] == measured["confirmedCount"] == expected and all(
        measured[name] == 0 for name in ("missingOrUnconfirmedCount", "multipleEventCount", "invalidTimingCount"))
    passed = complete and type(measured["p95ReceiptMs"]) is int and measured["p95ReceiptMs"] <= target
    write_private_json(args.load_evidence, {
        "schemaVersion": "1.0", "route": args.route, "windowStartUtc": start, "windowEndUtc": end,
        "expectedCaptures": expected, "maxP95ReceiptMs": target, "windowSeconds": seconds,
        "capturedPerSecond": round(measured["capturedCount"] / seconds, 6),
        "observedAtUtc": datetime.now(timezone.utc).isoformat(), "measurements": measured, "passed": passed,
    })
    if not passed:
        raise CheckFailed("The selected load window missed its capture count, confirmation or p95 target. Review the saved report.")
    print(f"PASS all {expected} V2 captures reached exactly one confirmed application receipt and the p95 target was met.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", required=True, choices=("direct", "relay"))
    parser.add_argument("--site-env", required=True, type=Path)
    parser.add_argument("--enrollment", action="store_true", help="Verify the optional enrollment deployment overlay.")
    parser.add_argument("--pg-service", help="Read the live checksum ledger using this approved libpq service.")
    parser.add_argument("--compose-executable", help="Use an installed standalone Compose executable.")
    parser.add_argument("--running-project", help="Verify the images of this running Docker Compose project.")
    parser.add_argument("--operator-env", type=Path, help="Add the standalone operator profile to the running image report.")
    parser.add_argument("--operator-running-project", help="Exact standalone operator Compose project name.")
    parser.add_argument("--expected-source-revision", help="Require this exact Git revision label on each running image.")
    parser.add_argument("--running-evidence", type=Path, help="Write verified running image IDs to a new private file.")
    parser.add_argument("--load-scope", type=Path, help="Protected JSON description of an approved completed load run.")
    parser.add_argument("--load-evidence", type=Path, help="Write aggregate capture and receipt timings to a new private file.")
    parser.add_argument("--event-scope", type=Path, help="Protected JSON selector for one approved capture event.")
    parser.add_argument("--pending-work", action="store_true",
                        help="Include scoped queue and fence fingerprints in event recovery evidence.")
    evidence = parser.add_mutually_exclusive_group()
    evidence.add_argument("--export-evidence", type=Path, help="Write original capture and receipt digests to a new private file.")
    evidence.add_argument("--compare-evidence", type=Path, help="Compare restored evidence against the original private file.")
    args = parser.parse_args()
    for project in (args.running_project, args.operator_running_project):
        if project and not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", project):
            parser.error("Select exact lowercase Docker Compose project names.")
    if bool(args.operator_env) != bool(args.operator_running_project) or (args.operator_env and
            (not args.running_project or args.operator_running_project == args.running_project)):
        parser.error("Operator evidence requires --operator-env, --operator-running-project and a distinct --running-project.")
    if args.running_evidence and not args.running_project:
        parser.error("--running-evidence requires --running-project.")
    if args.expected_source_revision and (not args.running_project or
            not re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", args.expected_source_revision)):
        parser.error("--expected-source-revision requires a full lowercase Git commit and --running-project.")
    if bool(args.load_scope) != bool(args.load_evidence) or (args.load_scope and not args.pg_service):
        parser.error("Load evidence requires --pg-service, --load-scope and --load-evidence.")
    if args.pending_work and not args.event_scope:
        parser.error("--pending-work requires an approved event selector.")
    if bool(args.event_scope) != bool(args.export_evidence or args.compare_evidence) or (args.event_scope and not args.pg_service):
        parser.error("Evidence comparison requires --pg-service, --event-scope, and one evidence output or comparison file.")
    try:
        images = check_deployment(args)
        if args.running_project:
            running = check_running_images(args.running_project, images, args.expected_source_revision)
            report = {"schemaVersion": "1.0", "route": args.route, "project": args.running_project,
                      "services": running}
            if args.operator_env:
                operator = check_operator_image(args.operator_env, args.compose_executable)
                running.update(check_running_images(args.operator_running_project, operator, args.expected_source_revision))
                report["operatorProject"] = args.operator_running_project
            if args.running_evidence:
                report["observedAtUtc"] = datetime.now(timezone.utc).isoformat()
                write_private_json(args.running_evidence, report)
        if args.pg_service:
            check_migrations(args)
        if args.event_scope:
            check_restore_evidence(args)
        if args.load_scope:
            check_load_evidence(args)
    except CheckFailed as error:
        parser.exit(1, f"Pilot preflight refused. {error}\n")
    except (KeyError, TypeError, ValueError, OSError, AttributeError):
        parser.exit(1, "Pilot preflight refused. Unexpected deployment or migration data.\n")


if __name__ == "__main__":
    main()
