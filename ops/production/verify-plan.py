"""Verify the resolved, nonsecret Compose model before site deployment."""
import json
import re
import sys
from pathlib import PurePosixPath
from urllib.parse import urlsplit
from uuid import UUID


def require(condition, message):
    if not condition:
        raise SystemExit("Invalid private deployment plan. " + message)


def validate_database(environment, key, service):
    fields = environment[key].split(";")
    parameters = dict(field.split("=", 1) for field in fields)
    require(len(parameters) == len(fields), f"{service} contains duplicate database parameters.")
    require(set(parameters) == {
        "Host", "Database", "Username", "Passfile", "SSL Mode", "Root Certificate", "Timeout",
        "Command Timeout", "Maximum Pool Size", "Log Parameters", "Include Error Detail",
    }, f"{service} has unexpected database settings.")
    require(re.fullmatch(r"(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z0-9-]+", parameters["Host"])
            and parameters["Database"] == "device_connect" and parameters["Username"] == f"dc_{service}_login"
            and parameters["Passfile"] == f"/run/secrets/{service}_pgpass"
            and parameters["SSL Mode"] == "VerifyFull" and parameters["Root Certificate"] == "/run/secrets/postgres_ca"
            and parameters["Log Parameters"] == "false" and parameters["Include Error Detail"] == "false",
            f"{service} must use its scoped database login and verified TLS without parameter logging.")


def validate(plan):
    services = plan["services"]
    networks = plan["networks"]
    secrets = plan["secrets"]
    names = set(services)
    require(names in ({"ingress", "control"}, {"ingress", "control", "worker"}), "Unexpected enabled services.")
    require(set(networks) == {f"{name}_private" for name in names}, "Unexpected network attachments.")
    external_names = {network.get("name") for network in networks.values()}
    require(None not in external_names and "" not in external_names and len(external_names) == len(names)
            and all(network.get("external") is True for network in networks.values()), "Private network names must be distinct.")

    uids = {"ingress": "16541:16541", "control": "16542:16542", "worker": "16543:16543"}
    database_keys = {"ingress": "DC_INGRESS_DATABASE", "control": "DC_CONTROL_DATABASE", "worker": "DC_WORKER_POSTGRES"}
    expected_mounts = {
        "ingress": {"ingress_settings", "ingress_tls", "ingress_pgpass", "gateway_ca", "postgres_ca"},
        "control": {"control_settings", "control_tls", "control_pgpass", "oidc_ca", "postgres_ca"},
        "worker": {"worker_pgpass", "postgres_ca"},
    }
    require(set(secrets) == set().union(*(expected_mounts[name] for name in names)), "Unexpected secret references.")
    paths = []
    for secret in secrets.values():
        require(set(secret) <= {"name", "file"} and "file" in secret, "Use externally supplied secret files.")
        path = PurePosixPath(secret["file"])
        require(path.is_absolute() and ".." not in path.parts, "Secret paths must be absolute.")
        paths.append(path)
    require(len(paths) == len(set(paths)), "Use separate role-specific secret files.")

    for name, service in services.items():
        require(re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", service["image"]), f"{name} image requires an immutable digest.")
        require(service["user"] == uids[name] and service.get("read_only") is True and service.get("cap_drop") == ["ALL"]
                and not service.get("privileged") and not service.get("network_mode"),
                f"{name} runtime privileges differ from the private baseline.")
        require(set(service["networks"]) == {f"{name}_private"}, f"{name} must use its own private network.")
        require({mount["source"] for mount in service["secrets"]} == expected_mounts[name], f"{name} has unexpected secrets.")
        environment = service["environment"]
        validate_database(environment, database_keys[name], name)
        require(all(value == "false" for key, value in environment.items() if key.startswith("DC_ENABLE_")),
                f"{name} unexpectedly enables an optional integration.")
        ports = service.get("ports", [])
        if name == "worker":
            require(not ports, "The worker must not publish a port.")
            for key in ("DC_WORKER_TENANT_ID", "DC_WORKER_FACILITY_ID", "DC_WORKER_ACTOR_ID"):
                identity = UUID(environment[key])
                require(identity.int != 0 and str(identity) == environment[key], "Worker scope and actor IDs must be canonical.")
            continue
        target = 8443 if name == "ingress" else 8444
        require(len(ports) == 1 and ports[0].get("host_ip") == "127.0.0.1" and int(ports[0]["target"]) == target
                and str(ports[0]["published"]) == f"1{target}" and ports[0].get("protocol", "tcp") == "tcp",
                f"{name} may publish only its assigned loopback HTTPS port.")
    issuer = urlsplit(services["control"]["environment"]["DC_OIDC_AUTHORITY"])
    require(issuer.scheme == "https" and issuer.hostname and issuer.username is None and issuer.password is None
            and not issuer.query and not issuer.fragment, "OIDC requires an approved fixed HTTPS issuer.")


try:
    validate(json.load(sys.stdin))
except (KeyError, TypeError, ValueError):
    raise SystemExit("Invalid private deployment plan. Supply the resolved JSON Compose model.") from None
print("PASS private deployment model: pinned images, loopback listeners, separated roles, networks and file-based secrets.")
