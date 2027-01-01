"""Assert the live OCI parser settings without printing environment or host mount paths."""
import json
import re
import sys


def require(condition, code, observed=None):
    if condition:
        return
    detail = "" if observed is None else f" ({json.dumps(observed, sort_keys=True)})"
    raise SystemExit(f"{code}{detail}")


def main(value):
    require(value["running"], "PARSER_ISOLATION_NOT_RUNNING")
    require(value["user"] == "16520:16530", "PARSER_ISOLATION_UID_MISMATCH", value["user"])
    require(value["network"] == "none", "PARSER_ISOLATION_NETWORK_MISMATCH", value["network"])
    require(value["memory"] == 256 * 1024 * 1024, "PARSER_ISOLATION_MEMORY_MISMATCH", value["memory"])
    cpus, quota, period = (value["nanoCpus"], value["cpuQuota"], value["cpuPeriod"])
    require(cpus == 1_000_000_000 or (cpus == 0 and quota == period and period > 0),
            "PARSER_ISOLATION_CPU_MISMATCH", {"nanoCpus": cpus, "quota": quota, "period": period})
    require(value["readOnlyRoot"], "PARSER_ISOLATION_ROOT_WRITABLE")

    project = value["project"]
    require(isinstance(project, str) and re.fullmatch(r"[a-z0-9][a-z0-9_-]*", project),
            "PARSER_ISOLATION_COMPOSE_PROJECT_UNKNOWN")

    configured_tmpfs = set(value["tmpfs"] or {})
    configured_tmpfs.update(entry["Target"] for entry in (value["mountConfiguration"] or [])
                            if entry.get("Type") == "tmpfs")
    require(configured_tmpfs == {"/tmp"}, "PARSER_ISOLATION_TMPFS_MISMATCH", sorted(configured_tmpfs))
    expected = {
        "/ipc": ("volume", True, project + "_parser-ipc"),
        "/operations/run-parser.sh": ("bind", False, ""),
        "/packages": ("volume", False, project + "_parser-files")
    }
    actual = {}
    for mount in value["mounts"]:
        destination = mount["destination"]
        require(destination not in actual, "PARSER_ISOLATION_DUPLICATE_MOUNT")
        if destination == "/tmp":
            require(mount["type"] == "tmpfs" and mount["writable"],
                    "PARSER_ISOLATION_TMP_MOUNT_NOT_PRIVATE")
        else:
            actual[destination] = (mount["type"], mount["writable"], mount["name"] or "")
    require(actual == expected, "PARSER_ISOLATION_PRIVATE_MOUNTS_MISMATCH",
            {path: [kind, writable] for path, (kind, writable, _) in actual.items()})


if __name__ == "__main__":
    main(json.load(sys.stdin))
