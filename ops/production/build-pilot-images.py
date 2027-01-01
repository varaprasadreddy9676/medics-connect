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


def build_command(args, project, revision, archive, metadata):
    exporter = io.StringIO()
    csv.writer(exporter).writerow(("type=oci", f"dest={archive}"))
    command = ["docker", "buildx", "build"]
    if args.builder:
        command += ["--builder", args.builder]
    command += ["--platform", args.platform, "--label", f"org.opencontainers.image.revision={revision}",
                "--sbom=true", "--provenance=mode=min", "--metadata-file", str(metadata),
                "--output", exporter.getvalue().rstrip("\r\n")]
    if project is None:
        return [*command, "--file", "ops/web/Dockerfile", "-"]
    return [*command, "--file", "ops/Dockerfile", "--target", "app", "--build-arg", f"APP={project}", "-"]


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
                subprocess.run(build_command(args, project, revision, archive, metadata), cwd=ROOT, stdin=stream, check=True)
            digest = json.loads(metadata.read_text(encoding="utf-8"))["containerimage.digest"]
            if not SHA256.fullmatch(digest) or archive.stat().st_size <= 0:
                raise ValueError(f"The export for {service} did not produce a valid OCI artifact.")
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
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        parser.exit(1, "Pilot image export did not complete. Inspect the build output before reusing artifacts.\n")


if __name__ == "__main__":
    main()
