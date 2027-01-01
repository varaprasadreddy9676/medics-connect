"""Verify the resolved, nonsecret Compose model before site deployment."""
import json
import re
import sys
from pathlib import PurePosixPath
from urllib.parse import urlsplit
from uuid import UUID

IMAGES = {
    "ingress": "DeviceConnect.Cloud.Api",
    "control": "DeviceConnect.Cloud.ControlApi",
    "worker": "DeviceConnect.Cloud.Worker",
    "capture_worker": "DeviceConnect.Cloud.CaptureWorker",
    "relay": "DeviceConnect.Cloud.RelayApi",
    "dispatcher": "DeviceConnect.Cloud.Dispatcher",
    "enrollment": "DeviceConnect.Cloud.EnrollmentApi",
}
SECRET_FILES = {
    "ingress_settings": "ingress/appsettings.Production.json",
    "ingress_tls": "ingress/server.pfx",
    "ingress_pgpass": "ingress/pgpass",
    "control_settings": "control/appsettings.Production.json",
    "control_tls": "control/server.pfx",
    "control_pgpass": "control/pgpass",
    "worker_pgpass": "worker/pgpass",
    "capture_worker_pgpass": "capture-worker/pgpass",
    "dispatcher_routes": "dispatcher/routes.json",
    "dispatcher_webhook_key": "dispatcher/webhook.key",
    "dispatcher_receiver_ca": "dispatcher/receiver-ca.pem",
    "dispatcher_pgpass": "dispatcher/pgpass",
    "relay_settings": "relay/appsettings.Production.json",
    "relay_tls": "relay/server.pfx",
    "relay_pgpass": "relay/pgpass",
    "relay_client_ca": "trust/relay-client-ca.pem",
    "ingress_ownership_certificate": "ingress/ownership-signer.pem",
    "ingress_ownership_key": "ingress/ownership-signer.key",
    "control_capture_certificate": "control/capture-signer.pem",
    "control_capture_key": "control/capture-signer.key",
    "enrollment_settings": "enrollment/appsettings.Production.json",
    "enrollment_tls": "enrollment/server.pfx",
    "enrollment_issuer": "enrollment/issuer.pfx",
    "enrollment_oidc_ca": "trust/enrollment-oidc-ca.pem",
    "enrollment_pgpass": "enrollment/pgpass",
    "gateway_ca": "trust/gateway-ca.pem",
    "oidc_ca": "trust/oidc-ca.pem",
    "postgres_ca": "trust/postgres-ca.pem",
}
SECRET_SOURCES = {
    "ingress": {"ingress_settings", "ingress_tls", "ingress_pgpass", "gateway_ca", "postgres_ca"},
    "control": {"control_settings", "control_tls", "control_pgpass", "oidc_ca", "postgres_ca"},
    "worker": {"worker_pgpass", "postgres_ca"},
    "capture_worker": {"capture_worker_pgpass", "postgres_ca"},
    "dispatcher": {"dispatcher_routes", "dispatcher_webhook_key", "dispatcher_receiver_ca", "dispatcher_pgpass", "postgres_ca"},
    "enrollment": {"enrollment_settings", "enrollment_tls", "enrollment_issuer", "enrollment_oidc_ca",
                   "enrollment_pgpass", "postgres_ca"},
    "relay": {"relay_settings", "relay_tls", "relay_pgpass", "relay_client_ca", "postgres_ca"},
}
DATABASE_KEYS = {
    "ingress": "DC_INGRESS_DATABASE", "control": "DC_CONTROL_DATABASE",
    "worker": "DC_WORKER_POSTGRES", "capture_worker": "DC_CAPTURE_WORKER_POSTGRES",
    "relay": "DC_RELAY_DATABASE", "dispatcher": "DC_DISPATCH_DATABASE", "enrollment": "DC_ENROLLMENT_DATABASE",
}
WORKER_GROUPS = {"worker": "16530", "capture_worker": "16531"}
SCOPED_IDS = {
    name: {f"{prefix}_{field}_ID" for field in ("TENANT", "FACILITY", "ACTOR")}
    for name, prefix in (("worker", "DC_WORKER"), ("capture_worker", "DC_CAPTURE_WORKER"))
}
CAPTURE_SECRETS = {
    "ingress": {"ingress_ownership_certificate", "ingress_ownership_key"},
    "control": {"control_capture_certificate", "control_capture_key"},
}
CAPTURE_ENV = {
    "ingress": {
        "DC_ENABLE_OWNERSHIP_V2": "true", "DC_ENABLE_CAPTURE_V2": "true",
        "DC_OWNERSHIP_SIGNER_CERTIFICATE": "/run/secrets/ingress_ownership_certificate",
        "DC_OWNERSHIP_SIGNER_KEY": "/run/secrets/ingress_ownership_key",
    },
    "control": {
        "DC_ENABLE_ISSUANCE_V2": "true", "DC_ENABLE_CAPTURE_V2": "true",
        "DC_ENABLE_CAPTURE_OPERATOR_COMMANDS_V2": "true",
        "DC_CAPTURE_SIGNER_CERTIFICATE": "/run/secrets/control_capture_certificate",
        "DC_CAPTURE_SIGNER_KEY": "/run/secrets/control_capture_key",
    },
}
WEB_RUNTIME_ENV = {
    "DOTNET_EnableDiagnostics": "0",
    "ASPNETCORE_ENVIRONMENT": "Production",
    "Logging__LogLevel__Default": "Warning",
    "Logging__LogLevel__Microsoft.AspNetCore": "Warning",
    "Logging__LogLevel__Microsoft.IdentityModel": "Warning",
    "Logging__LogLevel__Npgsql": "Warning",
}
HTTPS_ENV = {
    **WEB_RUNTIME_ENV,
    **{f"DC_ENABLE_{feature}": "false" for feature in (
        "ARTIFACT_V2", "ISSUANCE_V2", "OWNERSHIP_V2", "CAPTURE_V2", "STUDIO_SYNTHETIC")},
}
RELAY_CONTROL_ENV = {
    "DC_ENABLE_RELAY_STATUS_V2": "true",
    "DC_ENABLE_CAPTURE_CORRECTION_ASSERTIONS_V2": "true",
    "DC_ENABLE_CAPTURE_CORRECTION_PUBLICATION_V2": "1",
}
SERVICE_ENV = {
    "ingress": {
        **HTTPS_ENV, "DC_INGRESS_BIND_ADDRESS": "0.0.0.0", "DC_INGRESS_PORT": "8443",
        "DC_CLIENT_CA": "/run/secrets/gateway_ca", "DC_SERVER_PFX": "/run/secrets/ingress_tls",
    },
    "control": {
        **HTTPS_ENV, "DC_CONTROL_BIND_ADDRESS": "0.0.0.0", "DC_CONTROL_PORT": "8444",
        "DC_CONTROL_PFX": "/run/secrets/control_tls", "DC_OIDC_CA": "/run/secrets/oidc_ca",
    },
    "worker": {"DOTNET_EnableDiagnostics": "0", "DC_WORKER_PARSERS_FILE": "/ipc/deployments.json"},
    "capture_worker": {"DOTNET_EnableDiagnostics": "0", "DC_CAPTURE_WORKER_PARSERS_FILE": "/ipc/deployments.json"},
    "dispatcher": {"DOTNET_EnableDiagnostics": "0"},
    "enrollment": {
        **WEB_RUNTIME_ENV,
        "DC_ENROLLMENT_BIND_ADDRESS": "0.0.0.0", "DC_ENROLLMENT_PORT": "8447",
        "DC_ENROLLMENT_TLS_PFX": "/run/secrets/enrollment_tls",
        "DC_ENROLLMENT_ISSUER_PFX": "/run/secrets/enrollment_issuer",
        "DC_ENROLLMENT_OIDC_CA": "/run/secrets/enrollment_oidc_ca",
    },
    "relay": {
        **WEB_RUNTIME_ENV, "DC_RELAY_BIND_ADDRESS": "0.0.0.0", "DC_RELAY_PORT": "8445",
        "DC_RELAY_CLIENT_CA": "/run/secrets/relay_client_ca", "DC_RELAY_SERVER_PFX": "/run/secrets/relay_tls",
    },
}
SERVICE_KEYS = {
    "cap_drop", "cpus", "command", "entrypoint", "environment", "image", "init", "logging", "mem_limit",
    "networks", "pids_limit", "ports", "read_only", "restart", "secrets", "security_opt", "stop_grace_period",
    "tmpfs", "user", "working_dir", "volumes", "group_add",
}


def require(condition, message):
    if not condition:
        raise SystemExit("Invalid private deployment plan. " + message)


def dns_name(host):
    return host and re.fullmatch(
        r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}", host
    )


def mounted_path(text):
    path = PurePosixPath(text)
    require(path.is_absolute() and path.anchor == "/" and path != PurePosixPath("/")
            and str(path) == text and ".." not in path.parts and not any(c.isspace() for c in text),
            "Mount paths must be normalized absolute directories or files.")
    return path


def validate_database(environment, name):
    fields = environment[DATABASE_KEYS[name]].split(";")
    parameters = dict(field.split("=", 1) for field in fields)
    host = parameters.pop("Host", "")
    pools = {"ingress": "40", "control": "24", "worker": "8", "capture_worker": "8", "relay": "8", "dispatcher": "4", "enrollment": "4"}
    require(len(parameters) == len(fields) - 1 and dns_name(host) and parameters == {
        "Database": "device_connect", "Username": f"dc_{name}_login", "Passfile": f"/run/secrets/{name}_pgpass",
        "SSL Mode": "VerifyFull", "Root Certificate": "/run/secrets/postgres_ca",
        "Timeout": "5", "Command Timeout": "20", "Maximum Pool Size": pools[name],
        "Log Parameters": "false", "Include Error Detail": "false",
    }, f"{name} must use its exact scoped database login, bounds and verified TLS without parameter logging.")


def validate_environment(environment, name, capture_enabled, relay_enabled, direct_enabled):
    static = SERVICE_ENV[name] | (CAPTURE_ENV.get(name, {}) if capture_enabled else {})
    if relay_enabled and name == "control":
        static |= RELAY_CONTROL_ENV
    if direct_enabled and name == "control":
        static |= {"DC_CAPTURE_DIRECT_ENABLED": "1"}
    oidc_prefix = {"control": "DC_OIDC", "enrollment": "DC_ENROLLMENT_OIDC"}.get(name)
    specific = {f"{oidc_prefix}_AUTHORITY", f"{oidc_prefix}_AUDIENCE"} if oidc_prefix else SCOPED_IDS.get(name, set())
    require(set(environment) == set(static) | specific | {DATABASE_KEYS[name]}
            and all(environment[key] == value for key, value in static.items()),
            f"{name} environment differs from the approved private profile.")
    validate_database(environment, name)
    if oidc_prefix:
        text = environment[f"{oidc_prefix}_AUTHORITY"]
        issuer = urlsplit(text)
        require(text.startswith("https://") and dns_name(issuer.hostname) and issuer.username is None
                and issuer.password is None and not issuer.query and not issuer.fragment
                and not any(char.isspace() or char in "\\?#" for char in text)
                and issuer.port != 0 and re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", environment[f"{oidc_prefix}_AUDIENCE"]),
                "OIDC requires a fixed HTTPS DNS issuer and explicit audience.")
    for key in SCOPED_IDS.get(name, ()):
        identity = UUID(environment[key])
        require(identity.int != 0 and str(identity) == environment[key], "Worker scope and actor IDs must be canonical.")


def validate_worker_mount(service, secret_root, name):
    require(service.get("group_add") == [WORKER_GROUPS[name]] and not service.get("ports"), "Worker network or group access differs.")
    mounts = service.get("volumes", [])
    require(len(mounts) == 1, "Worker requires exactly one scoped IPC directory mount.")
    mount = mounts[0]
    require(set(mount) <= {"type", "source", "target", "read_only", "bind"} and mount.get("type") == "bind"
            and mount.get("target") == "/ipc" and mount.get("read_only") is True
            # Compose can omit an explicit false because it is the default for the long bind syntax.
            and mount.get("bind") in ({}, {"create_host_path": False}), "Worker IPC must be an existing read-only bind.")
    source = mounted_path(mount["source"])
    runtime_roots = {PurePosixPath("/run"), PurePosixPath("/var/run")}
    require(bool(runtime_roots.intersection(source.parents))
            and source.name not in {"docker.sock", "containerd.sock"}
            and source != secret_root and source not in secret_root.parents and secret_root not in source.parents,
            "Worker IPC must reference a dedicated parser directory.")


def validate_runtime(service, name, uid, assembly, command, pids_limit):
    require(re.fullmatch(r"[^\s]+@sha256:[0-9a-f]{64}", service["image"]), f"{name} image requires an immutable digest.")
    require(set(service) <= SERVICE_KEYS and service["user"] == f"{uid}:{uid}"
            and service.get("read_only") is True and service.get("cap_drop") == ["ALL"]
            and service.get("security_opt") == ["no-new-privileges:true"]
            and service.get("tmpfs") == ["/tmp:rw,nosuid,nodev,noexec,size=64m"]
            and service.get("logging") == {"driver": "local", "options": {"max-size": "10m", "max-file": "3"}}
            and service.get("entrypoint") == ["dotnet", f"/app/{assembly}.dll"]
            and (service.get("command") or []) == command and service.get("working_dir") == "/app",
            f"{name} runtime privileges or executable differ from the private baseline.")
    require(service.get("init") is True and service.get("restart") == "unless-stopped"
            and service.get("stop_grace_period") == "35s" and service.get("cpus") == 1
            and str(service.get("mem_limit")) == "536870912"
            and service.get("pids_limit") == pids_limit,
            f"{name} resource limits or lifecycle differ from the private baseline.")


def validate_site_relay_reference(plan):
    require(set(plan) <= {"name", "services", "networks"} and set(plan["services"]) == {"relay_site_reference"},
            "The site reference relay must run in a standalone project.")
    service = plan["services"]["relay_site_reference"]
    validate_runtime(service, "Site reference relay", 16546, "DeviceConnect.Relay", ["--reference", "/configuration"], 96)
    require(not any(service.get(key) for key in ("environment", "ports", "secrets", "group_add")),
            "The site reference relay must have no ports, environment overrides, or extra privileges.")

    networks = plan["networks"]
    required_networks = {"relay_uplink", "relay_target"}
    require(set(networks) == required_networks and set(service["networks"]) == required_networks
            and not any(service["networks"].values())
            and all(network.get("external") is True and set(network) <= {"name", "external", "ipam"}
                    and not network.get("ipam") and network.get("name") for network in networks.values())
            and len({network["name"] for network in networks.values()}) == 2,
            "The relay uplink and receiving networks must be distinct external networks.")

    mounts = service["volumes"]
    require(len(mounts) == 2 and {mount.get("target") for mount in mounts} == {"/configuration", "/data"},
            "The site reference relay requires exactly its configuration and data mounts.")
    sources = {}
    for mount in mounts:
        target = mount["target"]
        require(set(mount) <= {"type", "source", "target", "read_only", "bind"} and mount["type"] == "bind"
                and mount.get("read_only", False) is (target == "/configuration")
                and mount.get("bind") in ({}, {"create_host_path": False}),
                "The site relay requires an existing read-only configuration and writable data bind.")
        sources[target] = mounted_path(mount["source"])
    configuration, data = sources["/configuration"], sources["/data"]
    require(configuration != data and configuration not in data.parents and data not in configuration.parents
            and all(len(path.parts) >= 4 for path in sources.values()),
            "The configuration and data mounts must be dedicated nonoverlapping directories.")


def validate(plan):
    services = plan["services"]
    networks = plan["networks"]
    secrets = plan["secrets"]
    names = set(services)
    require(all(key in {"name", "services", "networks", "secrets"} or key.startswith("x-") for key in plan)
            and names - {"enrollment"} in ({"ingress", "control"}, {"ingress", "control", "worker"},
                          {"ingress", "control", "capture_worker"},
                          {"ingress", "control", "capture_worker", "relay"},
                          {"ingress", "control", "capture_worker", "dispatcher"}), "Unexpected deployment resources.")
    capture_enabled = "capture_worker" in names
    relay_enabled = "relay" in names
    direct_enabled = "dispatcher" in names
    role_secrets = {name: SECRET_SOURCES[name] | (CAPTURE_SECRETS.get(name, set()) if capture_enabled else set())
                    for name in names}
    require(set(networks) == {f"{name}_private" for name in names}, "Unexpected network attachments.")
    external_names = {network.get("name") for network in networks.values()}
    require(None not in external_names and "" not in external_names and len(external_names) == len(names)
            and all(network.get("external") is True and set(network) <= {"name", "external", "ipam"}
                    and not network.get("ipam") for network in networks.values()), "Private network names must be distinct.")

    require(set(secrets) == set().union(*role_secrets.values()), "Unexpected secret references.")
    roots = set()
    for name, secret in secrets.items():
        require(set(secret) <= {"name", "file"} and "file" in secret, "Use externally supplied secret files.")
        path = mounted_path(secret["file"])
        require(path.relative_to(path.parent.parent).as_posix() == SECRET_FILES[name],
                "Secret files must use their separate role-specific paths.")
        roots.add(path.parent.parent)
    require(len(roots) == 1 and PurePosixPath("/") not in roots, "Use one dedicated external secret root.")

    for name, service in services.items():
        uid = {"ingress": 16541, "control": 16542, "worker": 16543, "capture_worker": 16544, "relay": 16545, "dispatcher": 16547,
               "enrollment": 16548}[name]
        command = ["--private-direct", "/run/secrets/dispatcher_routes"] if name == "dispatcher" else []
        pids_limit = 96 if name in WORKER_GROUPS or name == "dispatcher" else 128
        validate_runtime(service, name, uid, IMAGES[name], command, pids_limit)
        require(set(service["networks"]) == {f"{name}_private"} and not any(service["networks"].values()),
                f"{name} must use its own private network without overrides.")
        expected = {source: "/app/appsettings.Production.json" if source.endswith("_settings") else f"/run/secrets/{source}"
                    for source in role_secrets[name]}
        mounts = service["secrets"]
        require(len(mounts) == len(expected) and all(set(mount) == {"source", "target"} for mount in mounts)
                and {mount["source"]: mount["target"] for mount in mounts} == expected,
                f"{name} has unexpected secret mounts.")
        validate_environment(service["environment"], name, capture_enabled, relay_enabled, direct_enabled)
        if name in WORKER_GROUPS:
            validate_worker_mount(service, next(iter(roots)), name)
            continue
        require(not service.get("volumes") and not service.get("group_add"), f"{name} must not mount host directories or add groups.")
        if name == "dispatcher":
            require(not service.get("ports"), "The private direct dispatcher must have no listener.")
            continue
        target = {"ingress": 8443, "control": 8444, "relay": 8445, "enrollment": 8447}[name]
        ports = service.get("ports", [])
        require(len(ports) == 1 and set(ports[0]) <= {"host_ip", "target", "published", "protocol", "mode"}
                and ports[0].get("host_ip") == "127.0.0.1" and int(ports[0]["target"]) == target
                and str(ports[0]["published"]) == f"1{target}" and ports[0].get("protocol", "tcp") == "tcp",
                f"{name} may publish only its assigned loopback HTTPS port.")


if __name__ == "__main__":
    try:
        options = sys.argv[1:]
        require(options in ([], ["--site-relay-reference"]), "Use --site-relay-reference for the standalone model.")
        model = json.load(sys.stdin)
        if options:
            validate_site_relay_reference(model)
            print("PASS standalone site relay reference model: separate networks and protected mount layout.")
        else:
            validate(model)
            print("PASS private deployment model: pinned images, loopback listeners, separated roles, networks and file-based secrets.")
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        raise SystemExit("Invalid private deployment plan. Supply the resolved JSON Compose model.") from None
