"""Check pilot build selection and local OCI export arguments without Docker."""
import csv
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location("builder", Path(__file__).with_name("build-pilot-images.py"))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class PilotImageBuildTests(unittest.TestCase):
    def test_route_and_optional_roles(self):
        self.assertEqual(set(builder.image_targets("direct", False, False)),
                         {"ingress", "control", "capture_worker", "dispatcher"})
        self.assertEqual(set(builder.image_targets("relay", True, True)),
                         {"ingress", "control", "capture_worker", "relay", "enrollment", "operator"})

    def test_application_and_operator_export(self):
        args = SimpleNamespace(builder="test", platform="linux/amd64")
        revision = "a" * 40
        archive = Path("release artifacts, v6") / "control.oci.tar"
        for project, dockerfile in [("DeviceConnect.Cloud.ControlApi", "ops/Dockerfile"), (None, "ops/web/Dockerfile")]:
            command = builder.build_command(args, "control", project, revision, archive, Path("metadata.json"))
            self.assertEqual(command[-1], "-")
            self.assertEqual(command[command.index("--file") + 1], dockerfile)
            self.assertNotIn("--push", command)
            self.assertNotIn("--load", command)
            self.assertIn("--sbom=true", command)
            self.assertIn("--provenance=mode=min", command)
            self.assertIn(f"org.opencontainers.image.revision={revision}", command)
            self.assertEqual(next(csv.reader([command[command.index("--output") + 1]])),
                             ["type=oci", f"dest={archive}", f"name=device-connect-pilot/control:{revision}"])


    def test_archive_requires_bound_sbom_provenance_and_revision(self):
        revision = "a" * 40
        platform = {"os": "linux", "architecture": "amd64"}

        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "fixture.oci.tar"
            with tarfile.open(archive, "w") as tar:
                def add(name, payload):
                    entry = tarfile.TarInfo(name)
                    entry.size = len(payload)
                    tar.addfile(entry, io.BytesIO(payload))

                def blob(document):
                    payload = json.dumps(document).encode()
                    digest = hashlib.sha256(payload).hexdigest()
                    add("blobs/sha256/" + digest, payload)
                    return {"digest": "sha256:" + digest, "size": len(payload)}

                config = blob({**platform, "config": {"Labels": {"org.opencontainers.image.revision": revision}}})
                image = {**blob({"config": config}), "platform": platform}
                annotations = {"vnd.docker.reference.type": "attestation-manifest",
                               "vnd.docker.reference.digest": image["digest"]}

                def attestation(predicates):
                    layers = [{**blob({"predicateType": predicate,
                                       "subject": [{"digest": {"sha256": image["digest"][7:]}}]}),
                               "mediaType": "application/vnd.in-toto+json",
                               "annotations": {"in-toto.io/predicate-type": predicate}} for predicate in predicates]
                    return {**blob({"layers": layers}), "annotations": annotations}

                sbom = "https://spdx.dev/Document"
                provenance = "https://slsa.dev/provenance/v0.2"
                index = blob({"manifests": [image, attestation((sbom, provenance))]})
                add("index.json", json.dumps({"manifests": [index]}).encode())

            builder.verify_oci_image(archive, index["digest"], "linux/amd64", revision)
            with self.assertRaisesRegex(ValueError, "requested platform and revision"):
                builder.verify_oci_image(archive, index["digest"], "linux/amd64", "b" * 40)
            with self.assertRaisesRegex(ValueError, "exported digest"):
                builder.verify_oci_image(archive, "sha256:" + "b" * 64, "linux/amd64", revision)


if __name__ == "__main__":
    unittest.main()
