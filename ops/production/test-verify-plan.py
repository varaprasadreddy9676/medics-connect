"""Render and exercise the checked-in production Compose guard without a Docker daemon."""
import copy
import json
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
DUMMY_DIGEST = "b" * 64


def resolved_plan(compose, environment, env_file, *overlays):
    args = [*compose, "--env-file", str(env_file), "-f", str(HERE / "compose.yaml")]
    for overlay in overlays:
        args += ["-f", str(HERE / f"compose.{overlay}.yaml")]
    result = subprocess.run([*args, "config", "--format", "json"], env=environment,
                            check=True, capture_output=True, text=True, timeout=20)
    return json.loads(result.stdout)


def verify(plan):
    args = [sys.executable, str(HERE / "verify-plan.py")]
    if "relay_site_reference" in plan["services"]:
        args.append("--site-relay-reference")
    return subprocess.run(args, input=json.dumps(plan),
                          text=True, capture_output=True, timeout=10)


def reject(label, source, keys, replacement, expected):
    plan = copy.deepcopy(source)
    node = plan
    for key in keys[:-1]:
        node = node[key]
    node[keys[-1]] = replacement
    result = verify(plan)
    if result.returncode != 1 or expected not in result.stderr or result.stdout:
        raise AssertionError(f"Plan guard did not reject the {label} fixture as expected.")
    print(f"PASS rejected {label}")


def main():
    standalone = os.environ.get("DC_PROD_TEST_COMPOSE_BIN")
    compose = [str(Path(standalone).resolve())] if standalone else ["docker", "compose"]

    with tempfile.TemporaryDirectory(prefix="dc-production-static-") as scratch:
        root = Path(scratch)
        env_file = root / "site.env"
        seed = (HERE / "site.env.example").read_text()
        for component in ("ingress", "control", "worker", "capture_worker", "relay", "dispatcher", "enrollment"):
            key = f"DC_PROD_{component.upper()}_IMAGE="
            seed = seed.replace(key + "\n", f"{key}example.invalid/device-connect/{component}@sha256:{DUMMY_DIGEST}\n")
        for worker_name in ("WORKER", "CAPTURE_WORKER"):
            for suffix, index in (("TENANT", 1), ("FACILITY", 2), ("ACTOR", 3)):
                key = f"DC_PROD_{worker_name}_{suffix}="
                seed = seed.replace(key + "\n", f"{key}12000000-0000-4000-8000-00000000000{index}\n")
        env_file.write_text(seed)
        # A fresh home protects against local Docker contexts, and this socket does not exist.
        environment = {"PATH": os.defpath + os.pathsep + os.environ.get("PATH", ""),
                       "HOME": scratch, "DOCKER_HOST": f"unix://{root / 'no-engine.sock'}"}
        base = resolved_plan(compose, environment, env_file)
        worker = resolved_plan(compose, environment, env_file, "worker")
        capture = resolved_plan(compose, environment, env_file, "capture")
        relay = resolved_plan(compose, environment, env_file, "capture", "relay")
        direct = resolved_plan(compose, environment, env_file, "capture", "direct")
        enrollment = resolved_plan(compose, environment, env_file, "capture", "enrollment")
        if standalone:
            for route in ("direct", "relay"):
                result = subprocess.run(
                    [sys.executable, str(HERE / "verify-pilot.py"), "--route", route, "--site-env", str(env_file),
                     "--enrollment", "--compose-executable", str(Path(standalone).resolve())],
                    env=environment, check=True, capture_output=True, text=True, timeout=25)
                if not result.stdout.startswith(f"PASS private {route} Compose profile"):
                    raise AssertionError("The pilot entry point did not attest the selected full profile.")
                print(f"PASS pilot {route} entry point with enrollment overlay")
        site_env = root / "site-relay.env"
        site_env.write_text((HERE / "relay-site-reference.env.example").read_text().replace(
            "DC_SITE_RELAY_IMAGE=\n", f"DC_SITE_RELAY_IMAGE=example.invalid/reference@sha256:{DUMMY_DIGEST}\n"))
        site_relay = json.loads(subprocess.check_output(
            [*compose, "--env-file", str(site_env), "-f", str(HERE / "compose.relay-site-reference.yaml"),
             "config", "--format", "json"], env=environment, timeout=20))
    for label, model in (("ingress/control", base), ("ingress/control and scoped worker", worker),
                         ("ingress/control and scoped capture worker", capture),
                         ("capture and private relay", relay), ("capture and private direct dispatcher", direct),
                         ("capture and private enrollment", enrollment), ("standalone site reference relay", site_relay)):
        result = verify(model)
        if result.returncode or not result.stdout.startswith("PASS"):
            raise AssertionError(f"Checked-in {label} profile did not pass. {result.stderr}")
        print(f"PASS rendered {label}")

    migration_batch = subprocess.check_output(
        [sys.executable, str(HERE.parent / "migration-batch.py"), "--private-capture"], text=True, timeout=10)
    baseline_marker = "VALUES ('014_canonical_capture.sql',"
    cancel_marker = "VALUES ('023_capture_operator_cancel.sql',"
    if migration_batch.count(baseline_marker) != 1 or migration_batch.count(cancel_marker) != 1 or (
        migration_batch.index(baseline_marker) >= migration_batch.index(cancel_marker)
    ):
        raise AssertionError("The private capture migration must include cancellation after the canonical capture schema.")
    scope_marker = "VALUES ('016_enrollment_scope.sql',"
    if migration_batch.count(scope_marker) != 1:
        raise AssertionError("The private capture migration must include scoped gateway enrollment.")
    print("PASS private capture migration includes operator cancellation and scoped enrollment.")

    direct_batch = subprocess.check_output(
        [sys.executable, str(HERE.parent / "migration-batch.py"), "--private-direct"], text=True, timeout=10)
    ordered_migrations = ("014_canonical_capture", "015_relay_handoff", "023_capture_operator_cancel",
                          "024_capture_direct_route", "025_capture_direct_delivery", "026_capture_direct_receipt",
                          "030_direct_receipt_outcome", "031_direct_his_reconciliation")
    positions = []
    for name in ordered_migrations:
        marker = f"VALUES ('{name}.sql',"
        if direct_batch.count(marker) != 1:
            raise AssertionError(f"The private direct migration must include {name} exactly once.")
        positions.append(direct_batch.index(marker))
    if positions != sorted(positions):
        raise AssertionError("The private direct migration must preserve dependency order.")
    print("PASS private direct migration preserves its ordered dependencies.")

    relay_manifest = json.loads(subprocess.check_output(
        [sys.executable, str(HERE.parent / "migration-batch.py"), "--private-relay", "--manifest"],
        text=True, timeout=10))
    required_relay = {"016_enrollment_scope.sql", "020_relay_operator_status.sql", "023_capture_operator_cancel.sql",
                      "028_capture_correction_publication.sql", "029_capture_correction_route_lock.sql"}
    if not required_relay <= relay_manifest.keys() or "025_capture_direct_delivery.sql" in relay_manifest:
        raise AssertionError("The private relay manifest is missing its scoped operator or correction dependencies.")
    print("PASS private relay manifest covers enrollment, operator status and correction publication.")

    spec = importlib.util.spec_from_file_location("pilot_preflight", HERE / "verify-pilot.py")
    pilot = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pilot)
    for route, expected_table, excluded_table in (
        ("direct", "dc.capture_direct_delivery", "dc.relay_handoff"),
        ("relay", "dc.relay_handoff", "dc.capture_direct_delivery"),
    ):
        for template in ("pilot-restore-evidence.sql", "pilot-restore-pending.sql", "pilot-load.sql"):
            query = pilot.route_query(template, route)
            if expected_table not in query or excluded_table in query or "-- BEGIN " in query:
                raise AssertionError(f"Pilot {route} recovery query includes the wrong delivery route.")
    print("PASS recovery and load queries select only the configured delivery route.")

    ingress = ("services", "ingress")
    control = ("services", "control")
    runner = ("services", "worker")
    capture_runner = ("services", "capture_worker")
    relay_api = ("services", "relay")
    dispatcher = ("services", "dispatcher")
    enroll = ("services", "enrollment")
    negative = [
        ("public enrollment listener", enrollment, enroll + ("ports", 0, "host_ip"), "0.0.0.0", "loopback HTTPS port"),
        ("enrollment password in environment", enrollment, enroll + ("environment", "DC_ENROLLMENT_ISSUER_PASSWORD"),
         "synthetic-password", "environment differs"),
        ("enrollment signing key mounted as HTTPS leaf", enrollment,
         enroll + ("environment", "DC_ENROLLMENT_TLS_PFX"), "/run/secrets/enrollment_issuer", "environment differs"),
        ("unapproved enrollment issuer", enrollment, enroll + ("environment", "DC_ENROLLMENT_OIDC_AUTHORITY"),
         "http://oidc.example.invalid/realms/enrollment", "fixed HTTPS DNS issuer"),

        ("direct dispatcher listener", direct, dispatcher + ("ports",), base["services"]["control"]["ports"],
         "must have no listener"),
        ("synthetic dispatcher mode", direct, dispatcher + ("command",), ["--synthetic", "/run/secrets/dispatcher_routes"],
         "runtime privileges"),
        ("direct Control toggle without dispatcher", capture,
         control + ("environment", "DC_CAPTURE_DIRECT_ENABLED"), "1", "environment differs"),

        ("mutable image", base, ingress + ("image",), "example.invalid/ingress:latest", "immutable digest"),
        ("public listener", base, ingress + ("ports", 0, "host_ip"), "0.0.0.0", "loopback HTTPS port"),
        ("extra listener", base, control + ("ports",), base["services"]["control"]["ports"] * 2, "loopback HTTPS port"),
        ("writable host mount", base, ingress + ("volumes",), [
            {"type": "bind", "source": "/srv/fixture", "target": "/app", "read_only": False}], "must not mount"),
        ("shared network name", base, ("networks", "control_private", "name"), base["networks"]["ingress_private"]["name"],
         "network names must be distinct"),
        ("privileged service", base, ingress + ("privileged",), True, "runtime privileges"),
        ("removed privilege restriction", base, ingress + ("security_opt",), [], "runtime privileges"),
        ("extra capabilities", base, ingress + ("cap_add",), ["NET_ADMIN"], "runtime privileges"),
        ("remote container logs", base, ingress + ("logging",), {"driver": "syslog"}, "runtime privileges"),
        ("unapproved executable", base, ingress + ("entrypoint",), ["/bin/sh"], "runtime privileges"),
        ("unbounded memory", base, ingress + ("mem_limit",), "0", "resource limits"),
        ("unbounded worker processes", worker, runner + ("pids_limit",), -1, "resource limits"),
        ("environment secret source", base, ("secrets", "ingress_tls"), {"environment": "SYNTHETIC_KEY"}, "secret files"),
        ("wrong role's secret file", base, ("secrets", "control_pgpass", "file"),
         base["secrets"]["ingress_pgpass"]["file"], "role-specific paths"),
        ("shadowed secret mount", base, control + ("secrets", 0, "target"), "/app/DeviceConnect.Cloud.ControlApi.dll",
         "unexpected secret mounts"),
        ("credential-bearing OIDC URL", base, control + ("environment", "DC_OIDC_AUTHORITY"),
         "https://fixture@oidc.example.invalid/realms/device-connect", "fixed HTTPS DNS issuer"),
        ("HTTP OIDC URL", base, control + ("environment", "DC_OIDC_AUTHORITY"),
         "http://oidc.example.invalid/realms/device-connect", "fixed HTTPS DNS issuer"),
        ("OIDC backchannel override", base, control + ("environment", "DC_OIDC_BACKCHANNEL_HOST"),
         "fixture.example.invalid", "environment differs"),
        ("optional integration enabled", base, control + ("environment", "DC_ENABLE_STUDIO_SYNTHETIC"), "true",
         "environment differs"),
        ("writable parser socket mount", worker, runner + ("volumes", 0, "read_only"), False, "existing read-only bind"),
        ("automatically created parser mount", worker, runner + ("volumes", 0, "bind"), {"create_host_path": True},
         "existing read-only bind"),
        ("Docker socket as parser source", worker, runner + ("volumes", 0, "source"), "/var/run/docker.sock",
         "dedicated parser directory"),
        ("host configuration directory as parser source", worker, runner + ("volumes", 0, "source"), "/etc/device-connect",
         "dedicated parser directory"),
        ("uncanonical worker scope", worker, runner + ("environment", "DC_WORKER_TENANT_ID"),
         "00000000-0000-0000-0000-000000000000", "IDs must be canonical"),
        ("worker parser definition outside scoped IPC", worker, runner + ("environment", "DC_WORKER_PARSERS_FILE"),
         "/tmp/deployments.json", "environment differs"),
        ("capture enabled outside its profile", base, ingress + ("environment", "DC_ENABLE_CAPTURE_V2"), "true",
         "environment differs"),
        ("capture missing ingress activation", capture, ingress + ("environment", "DC_ENABLE_CAPTURE_V2"), "false",
         "environment differs"),
        ("capture missing operator status and cancellation", capture,
         control + ("environment", "DC_ENABLE_CAPTURE_OPERATOR_COMMANDS_V2"), "false", "environment differs"),
        ("foreign capture signer file", capture, ("secrets", "control_capture_key", "file"),
         capture["secrets"]["ingress_ownership_key"]["file"], "role-specific paths"),
        ("unapproved capture signer mount", capture, control + ("environment", "DC_CAPTURE_SIGNER_KEY"),
         "/tmp/key", "environment differs"),
        ("capture worker inherited V1 parser group", capture, capture_runner + ("group_add",), ["16530"],
         "Worker network or group access"),
        ("unscoped capture worker", capture, capture_runner + ("environment", "DC_CAPTURE_WORKER_FACILITY_ID"),
         "00000000-0000-0000-0000-000000000000", "IDs must be canonical"),
        ("public relay listener", relay, relay_api + ("ports", 0, "host_ip"), "0.0.0.0", "loopback HTTPS port"),
        ("shared relay database login", relay, relay_api + ("environment", "DC_RELAY_DATABASE"),
         relay["services"]["control"]["environment"]["DC_CONTROL_DATABASE"], "verified TLS"),
        ("wrong relay client CA", relay, ("secrets", "relay_client_ca", "file"),
         relay["secrets"]["gateway_ca"]["file"], "role-specific paths"),
        ("relay missing operator status", relay, control + ("environment", "DC_ENABLE_RELAY_STATUS_V2"),
         "false", "environment differs"),
        ("relay without correction intake", relay, control + ("environment", "DC_ENABLE_CAPTURE_CORRECTION_ASSERTIONS_V2"),
         "false", "environment differs"),
        ("merged site reference networks", site_relay, ("networks", "relay_target", "name"),
         site_relay["networks"]["relay_uplink"]["name"], "distinct external networks"),
        ("site reference exposed port", site_relay, ("services", "relay_site_reference", "ports"),
         ["8445:8445"], "must have no ports"),
        ("site reference writable configuration", site_relay,
         ("services", "relay_site_reference", "volumes", 0, "read_only"), False, "read-only configuration"),
    ]
    key = "DC_INGRESS_DATABASE"
    dsn = base["services"]["ingress"]["environment"][key]
    for label, altered in (
        ("database password in rendered model", dsn + ";Password=synthetic-fixture"),
        ("repeated database parameter", dsn + ";SSL Mode=VerifyFull"),
        ("database TLS downgrade", dsn.replace("VerifyFull", "Require")),
        ("database parameter logging", dsn.replace("Log Parameters=false", "Log Parameters=true")),
        ("database user substitution", dsn.replace("dc_ingress_login", "dc_control_login")),
    ):
        negative.append((label, base, ingress + ("environment", key), altered, "verified TLS"))
    for case in negative:
        reject(*case)
    print(f"PASS private production Compose model and {len(negative)} negative static cases.")


if __name__ == "__main__":
    main()
