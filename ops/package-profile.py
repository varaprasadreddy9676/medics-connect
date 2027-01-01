"""Generate package evidence and bind the signed synthetic assignment to its exact artifact."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET

from bootstrap import DEV, write_json, write, write_env, openssl


def digest(path):
    with path.open("rb") as contents:
        return hashlib.file_digest(contents, "sha256").hexdigest()


def evidence(publish, test_results, output, rid, parser="DeviceConnect.Plugin.SampleParser", version="1.0.0"):
    source = json.loads((publish / (parser + ".deps.json")).read_text())
    scan = json.loads((output / "scan.json").read_text())
    if any(dependency.get("vulnerabilities") for project in scan.get("projects", [])
           for framework in project.get("frameworks", [])
           for name in ["topLevelPackages", "transitivePackages"]
           for dependency in framework.get(name, [])):
        raise SystemExit("The reference parser dependency scan contains an advisory.")
    components = []
    for coordinate, metadata in source["libraries"].items():
        name, version = coordinate.rsplit("/", 1)
        if metadata["type"] == "package":
            components.append(dict(type="library", name=name, version=version, purl=f"pkg:nuget/{name}@{version}"))
    write_json(output / "sbom.json", dict(bomFormat="CycloneDX", specVersion="1.6", version=1,
               serialNumber="urn:uuid:" + str(uuid.uuid4()), metadata=dict(component=dict(
                   type="application", name=parser, version=version)),
               components=components))
    root = ET.parse(test_results).getroot()
    counters = root.find(".//{*}Counters")
    if counters is None or int(counters.attrib.get("passed", "0")) < 1 or int(counters.attrib.get("failed", "1")):
        raise SystemExit("Successful parser test evidence is required before signing.")
    write_json(output / "tests.json", dict(targetArtifact=rid, actualTestCounters=counters.attrib,
               testReportSha256=digest(test_results)))


def sign(input_file, signature):
    authority = DEV / "pki" / "assignment-authority"
    openssl("cms", "-sign", "-binary", "-in", input_file, "-signer", authority.with_suffix(".pem"),
            "-inkey", authority.with_suffix(".key"), "-md", "sha256", "-outform", "DER", "-out", signature)


def stage(archive, manifest):
    if re.fullmatch(r"[0-9a-f]{64}", manifest) is None:
        raise SystemExit("The package builder did not return a manifest SHA-256.")
    package = digest(archive)
    plugin = DEV / "plugin"
    fixture = json.loads((DEV / "fixture.json").read_text())
    now = dt.datetime.now(dt.UTC)
    approved = []
    for site in fixture["sites"]:
        edge = DEV / "edge" / site["label"]
        lock = dict(lockVersion=1, profileId="dc.sim.nct", profileVersion="1.0.0",
                    certification="SIMULATOR_ONLY", transport="tcp-line-v1", protocol="dc.sim.line.v1",
                    parser=dict(pluginId="dc.parser.sim-line", packageVersion="1.0.0", manifestSha256=manifest,
                                parserPackageSha256=package, contractMajor=1, contractMinor=0),
                    mapping=dict(id="sim-nct-r-l", version="1.0.0", contextIssuer="urn:dc:demo:order",
                                 unitProfileDeclared="mmHg"),
                    capabilities=dict(receive=True, patientIdentifier=False, orderIdentifier=True, worklist=False,
                                      captureCommand=False), limits=dict(maxInputBytes=65536, deadlineMs=2000),
                    scope={key: site[key] for key in ["tenantId", "facilityId"]})
        write_json(edge / "profile-lock.json", lock)
        sign(edge / "profile-lock.json", edge / "profile-lock.p7s")
        lock_digest = digest(edge / "profile-lock.json")
        approved.append(dict(tenantId=site["tenantId"], facilityId=site["facilityId"], profileLockSha256=lock_digest))
        assignment = {key: site[key] for key in ["tenantId", "gatewayId", "assignmentId", "deviceId"]}
        assignment.update(syntheticOnly=True, generation=1, profileLockSha256=lock_digest,
                          notBeforeUtc=(now - dt.timedelta(minutes=2)).isoformat(),
                          expiresAtUtc=(now + dt.timedelta(days=5)).isoformat(),
                          cloudOrigin="https://localhost:8443/", gatewayCertificateSha256=site["certificateSha256"],
                          tcpPort=5077, serial=None)
        write_json(edge / "assignment.json", assignment)
        sign(edge / "assignment.json", edge / "assignment.p7s")
    write_json(plugin / "approval.json", dict(manifestSha256=manifest, packageSha256=package, locks=approved))
    write_json(plugin / "input/deployments.json", [dict(pluginId="dc.parser.sim-line", packageVersion="1.0.0",
               manifestSha256=manifest, packageSha256=package, socketPath="/ipc/runtime/parser.sock",
               nonceFile="/ipc/runtime/nonce")])
    shutil.copyfile(archive, plugin / "input/reference.dcplugin")
    (plugin / "manifest.env").unlink()
    write_env(plugin / "manifest.env", dict(DC_PARSER_VERSION="1.0.0", DC_PARSER_MANIFEST_SHA256=manifest,
                                         DC_PARSER_PACKAGE_SHA256=package))
    write(plugin / ".packaged", "Approved synthetic parser reference package.\n")
    print(f"Signed parser manifest {manifest}.")


if __name__ == "__main__":
    command, *args = sys.argv[1:]
    if command == "evidence":
        evidence(*map(Path, args[:3]), args[3])
    elif command == "capture-evidence":
        evidence(*map(Path, args[:3]), args[3], parser="DeviceConnect.Plugin.CaptureParser", version="2.0.0")
    elif command == "stage":
        stage(Path(args[0]), args[1])
    else:
        raise SystemExit("Unsupported package operation.")
