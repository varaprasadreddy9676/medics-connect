#!/usr/bin/env python3
"""Export the selected Device Connect pilot images from one committed Git tree."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SHA256 = re.compile(r"sha256:[a-f0-9]{64}")
REVISION = re.compile(r"(?:[a-f0-9]{40}|[a-f0-9]{64})")


def image_targets(route, enrollment, operator):
    targets = {
        "ingress": "DeviceConnect.Cloud.Api",
        "control": "DeviceConnect.Cloud.ControlApi",
        "capture_worker": "DeviceConnect.Cloud.CaptureWorker",
        **({"dispatcher": "DeviceConnect.Cloud.Dispatcher"} if route == "direct"
           else {"relay": "DeviceConnect.Cloud.RelayApi"}),
    }
    if enrollment:
        targets["enrollment"] = "DeviceConnect.Cloud.EnrollmentApi"
    if operator:
        targets["operator"] = None
    return targets


def build_command(args, service, project, revision, archive, metadata):
    exporter = io.StringIO()
    # BuildKit uses the image name when assigning subjects to exported in-toto statements.
    csv.writer(exporter).writerow(("type=oci", f"dest={archive}",
                                   f"name=device-connect-pilot/{service}:{revision}"))
    command = ["docker", "buildx", "build"]
    if args.builder:
        command += ["--builder", args.builder]
    command += ["--platform", args.platform, "--label", f"org.opencontainers.image.revision={revision}",
                "--sbom=true", "--provenance=mode=min", "--metadata-file", str(metadata),
                "--output", exporter.getvalue().rstrip("\r\n")]
    if project is None:
        return [*command, "--file", "ops/web/Dockerfile", "-"]
    return [*command, "--file", "ops/Dockerfile", "--target", "app", "--build-arg", f"APP={project}", "-"]


def verify_oci_image(archive, digest, platform, revision):
    with tarfile.open(archive, "r:") as image:
        def read_json(name, limit):
            member = image.getmember(name)
            if not member.isfile() or not 0 < member.size <= limit:
                raise ValueError("The OCI image contains invalid metadata.")
            with image.extractfile(member) as data:
                payload = data.read()
            return payload, json.loads(payload)

        def read_blob(descriptor, limit=1024 * 1024):
            blob_digest = descriptor["digest"]
            if not SHA256.fullmatch(blob_digest):
                raise ValueError("The OCI descriptor digest is invalid.")
            payload, value = read_json("blobs/sha256/" + blob_digest[7:], limit)
            if len(payload) != descriptor["size"] or hashlib.sha256(payload).hexdigest() != blob_digest[7:]:
                raise ValueError("The OCI metadata blob does not match its descriptor.")
            return value

        payload, index = read_json("index.json", 1024 * 1024)
        if "sha256:" + hashlib.sha256(payload).hexdigest() != digest:
            roots = index["manifests"]
            if len(roots) != 1 or roots[0]["digest"] != digest:
                raise ValueError("The OCI index does not identify the exported digest.")
            index = read_blob(roots[0])

        os_name, architecture = platform.split("/")
        manifests = index["manifests"]
        runtime = [item for item in manifests if
                   item.get("platform", {}).get("os") == os_name and
                   item.get("platform", {}).get("architecture") == architecture]
        if len(runtime) != 1:
            raise ValueError("The OCI index does not contain one image for the requested platform.")
        runtime = runtime[0]
        runtime_digest = runtime["digest"]
        config = read_blob(read_blob(runtime)["config"])
        if config["os"] != os_name or config["architecture"] != architecture or \
                config["config"]["Labels"]["org.opencontainers.image.revision"] != revision:
            raise ValueError("The OCI image configuration does not match the requested platform and revision.")

        predicates = set()
        for descriptor in manifests:
            if descriptor == runtime:
                continue
            annotation = descriptor.get("annotations", {})
            if annotation.get("vnd.docker.reference.type") != "attestation-manifest" or \
                    annotation.get("vnd.docker.reference.digest") != runtime_digest:
                raise ValueError("An OCI index entry is not an attestation for the requested image.")
            attestation = read_blob(descriptor)
            if "subject" in attestation and attestation["subject"]["digest"] != runtime_digest:
                raise ValueError("The OCI attestation manifest refers to another image.")
            for layer in attestation["layers"]:
                if layer["mediaType"] != "application/vnd.in-toto+json":
                    continue
                statement = read_blob(layer, 96 * 1024 * 1024)
                predicate = statement["predicateType"]
                if predicate != layer.get("annotations", {}).get("in-toto.io/predicate-type") or \
                        not any(subject["digest"].get("sha256") == runtime_digest[7:]
                                for subject in statement["subject"]):
                    raise ValueError("The in-toto statement is not bound to the exported image.")
                predicates.add(predicate)
        if "https://spdx.dev/Document" not in predicates or not predicates.intersection({
                "https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"}):
            raise ValueError("The OCI image lacks its SBOM or SLSA provenance statement.")


def run_build(args):
    revision = subprocess.check_output(["git", "rev-parse", "--verify", "HEAD^{commit}"], cwd=ROOT, text=True).strip()
    if not REVISION.fullmatch(revision):
        raise ValueError("Could not identify the exact committed Device Connect revision.")
    output = args.output.resolve()
    output.mkdir(mode=0o700)
    images = {}
    with tempfile.TemporaryDirectory(prefix=".build-", dir=output) as work:
        source = Path(work) / "source.tar"
        with source.open("wb") as stream:
            subprocess.run(["git", "archive", "--format=tar", revision, "--", "global.json", "Directory.Build.props",
                            ".dockerignore", "src", "contracts", "apps/web", "design", "ops/Dockerfile", "ops/web"],
                           cwd=ROOT, stdout=stream, check=True)

        for service, project in image_targets(args.route, args.enrollment, args.operator).items():
            print(f"Exporting {service} from {revision}.", flush=True)
            archive = output / f"{service}.oci.tar"
            metadata = Path(work) / f"{service}.metadata.json"
            with source.open("rb") as stream:
                subprocess.run(build_command(args, service, project, revision, archive, metadata), cwd=ROOT, stdin=stream, check=True)
            digest = json.loads(metadata.read_text(encoding="utf-8"))["containerimage.digest"]
            if not SHA256.fullmatch(digest) or archive.stat().st_size <= 0:
                raise ValueError(f"The export for {service} did not produce a valid OCI artifact.")
            try:
                verify_oci_image(archive, digest, args.platform, revision)
            except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as error:
                raise ValueError(f"The OCI archive for {service} failed verification. {error}") from error
            with archive.open("rb") as stream:
                archive_sha = hashlib.file_digest(stream, "sha256").hexdigest()
            images[service] = {"archive": archive.name, "archiveSha256": archive_sha,
                               "archiveBytes": archive.stat().st_size, "ociDigest": digest}

    manifest = {"schemaVersion": "1.0", "sourceRevision": revision, "route": args.route,
                "platform": args.platform, "images": images}
    with (output / "pilot-image-inventory.json").open("x", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(f"PASS exported {len(images)} images with digest inventory.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", required=True, choices=("direct", "relay"))
    parser.add_argument("--platform", required=True, choices=("linux/amd64", "linux/arm64"))
    parser.add_argument("--builder", help="Select an existing Buildx builder with OCI export support.")
    parser.add_argument("--enrollment", action="store_true")
    parser.add_argument("--operator", action="store_true")
    parser.add_argument("--output", required=True, type=Path, help="New private release artifact directory.")
    args = parser.parse_args()
    try:
        run_build(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Pilot image export did not complete. {error}\n")


if __name__ == "__main__":
    main()
