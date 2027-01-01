#!/usr/bin/env python3
"""Check the selected private pilot Compose model and optionally the deployed migration ledger."""

import argparse
import json
import os
from pathlib import Path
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", required=True, choices=("direct", "relay"))
    parser.add_argument("--site-env", required=True, type=Path)
    parser.add_argument("--enrollment", action="store_true", help="Verify the optional enrollment deployment overlay.")
    parser.add_argument("--pg-service", help="Read the live checksum ledger using this approved libpq service.")
    parser.add_argument("--compose-executable", help="Use an installed standalone Compose executable.")
    args = parser.parse_args()
    try:
        check_deployment(args)
        if args.pg_service:
            check_migrations(args)
    except CheckFailed as error:
        parser.exit(1, f"Pilot preflight refused. {error}\n")
    except (KeyError, TypeError, ValueError):
        parser.exit(1, "Pilot preflight refused. Unexpected deployment or migration data.\n")


if __name__ == "__main__":
    main()
