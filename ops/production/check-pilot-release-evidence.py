#!/usr/bin/env python3
"""Check that the Windows and cloud reports describe one pilot release."""
import argparse
import json
from pathlib import Path
import re


SHA256 = re.compile(r"sha256:[a-f0-9]{64}")
REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")
SIGNER_THUMBPRINT = re.compile(r"[a-fA-F0-9]{40}")
PREFLIGHT_STAGES = {"captureRegression", "captureV2Spool", "enrollmentProtection", "installedService"}
INSTALLER_FILES = {"DeviceConnect.msi", "DeviceConnectSetup.exe"}


class EvidenceRefused(Exception):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceRefused(message)


def load_report(path):
    def unique_fields(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "A report contains repeated field names.")
        return result

    with path.open("rb") as stream:
        data = stream.read(65_537)
    require(0 < len(data) <= 65_536, "A report is missing or larger than expected.")
    report = json.loads(data, object_pairs_hook=unique_fields)
    require(isinstance(report, dict) and report.get("schemaVersion") == "1.0", "A report schema is unsupported.")
    return report


def check_reports(inventory, running, preflight, installer, version, expected_signer):
    require(SIGNER_THUMBPRINT.fullmatch(expected_signer), "An explicit approved Windows signer thumbprint is required.")
    revision = inventory["sourceRevision"]
    route = inventory["route"]
    require(REVISION.fullmatch(revision) and route in ("direct", "relay"), "The image inventory scope is invalid.")
    require(running["route"] == route, "The deployed cloud report uses a different HIS route.")
    require(preflight["sourceRevision"] == revision and preflight["workingTreeHasChanges"] is False,
            "The Windows preflight used a different or modified source revision.")

    base = {"ingress", "control", "capture_worker", "dispatcher" if route == "direct" else "relay"}
    images = inventory["images"]
    services = running["services"]
    expected = set(images)
    require(base <= expected <= base | {"enrollment", "operator"} and set(services) == expected,
            "The running cloud roles differ from the selected image inventory.")
    if "operator" in expected:
        require(re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", running.get("operatorProject") or "") and
                running["operatorProject"] != running["project"],
                "The operator image must be verified in its own Compose project.")
    for role in sorted(expected):
        image = images[role]
        service = services[role]
        digest = image["ociDigest"]
        require(SHA256.fullmatch(digest) and service["imageReference"].endswith("@" + digest) and
                SHA256.fullmatch(service["imageId"]) and service["state"] == "running" and
                service["dockerHealth"] in (None, "healthy") and service.get("sourceRevision") == revision,
                f"The running image evidence for {role} differs from the approved candidate.")

    stages = preflight["stages"]
    require(preflight["passed"] is True and len(stages) == len(PREFLIGHT_STAGES) and
            {stage["name"] for stage in stages if stage["outcome"] == "PASS"} == PREFLIGHT_STAGES,
            "The Windows preflight report lacks a passing result for each stage.")
    upgrade = installer.get("upgrade")
    candidate = installer["baseline"] if upgrade is None else upgrade
    expected_steps = ["install", "repair", "uninstall", "reinstall"]
    if upgrade is not None:
        expected_steps.insert(1, "upgrade")
    require(installer["outcome"] == "passed" and installer["completedStages"] == expected_steps and
            installer["cleanup"] == "passed" and installer["failedStage"] is None,
            "The signed installer rehearsal is incomplete.")
    require(candidate["version"] == version and candidate["sourceRevision"] == revision and
            candidate["sourceRevisionVerified"] is True, "The installed Windows candidate is a different release.")
    artifacts = candidate["artifacts"]
    require(len(artifacts) == len(INSTALLER_FILES) and {artifact["file"] for artifact in artifacts} == INSTALLER_FILES,
            "The installer evidence must identify both the MSI and Setup EXE.")
    for artifact in artifacts:
        require(re.fullmatch(r"[a-f0-9]{64}", artifact["sha256"]) and
                SIGNER_THUMBPRINT.fullmatch(artifact["signerThumbprint"]) and
                type(artifact["byteLength"]) is int and artifact["byteLength"] > 0,
                "An installer artifact is missing its hash, size or verified signer.")
    require(all(artifact["signerThumbprint"].lower() == expected_signer.lower() for artifact in artifacts),
            "The MSI and Setup EXE must use the approved Windows signer.")
    return revision, route, len(services)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-inventory", required=True, type=Path)
    parser.add_argument("--running-evidence", required=True, type=Path)
    parser.add_argument("--windows-preflight", required=True, type=Path)
    parser.add_argument("--windows-installer", required=True, type=Path)
    parser.add_argument("--version", required=True, help="Expected final Windows installer version.")
    parser.add_argument("--expected-windows-signer", required=True,
                        help="Approved Windows signing certificate thumbprint from the site release approval.")
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}", args.version),
                "An explicit Windows installer version is required.")
        revision, route, role_count = check_reports(
            load_report(args.image_inventory), load_report(args.running_evidence),
            load_report(args.windows_preflight), load_report(args.windows_installer),
            args.version, args.expected_windows_signer)
    except EvidenceRefused as error:
        parser.exit(1, f"Release evidence refused. {error}\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        parser.exit(1, "Release evidence refused. Could not read the selected release evidence.\n")
    print(f"PASS Windows {args.version} and {role_count} {route} cloud services match source revision {revision}.")


if __name__ == "__main__":
    main()
