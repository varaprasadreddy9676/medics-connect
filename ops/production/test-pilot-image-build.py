"""Check pilot build selection and local OCI export arguments without Docker."""
import csv
import importlib.util
from pathlib import Path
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
            command = builder.build_command(args, project, revision, archive, Path("metadata.json"))
            self.assertEqual(command[-1], "-")
            self.assertEqual(command[command.index("--file") + 1], dockerfile)
            self.assertNotIn("--push", command)
            self.assertNotIn("--load", command)
            self.assertIn("--sbom=true", command)
            self.assertIn("--provenance=mode=min", command)
            self.assertIn(f"org.opencontainers.image.revision={revision}", command)
            self.assertEqual(next(csv.reader([command[command.index("--output") + 1]])),
                             ["type=oci", f"dest={archive}"])


if __name__ == "__main__":
    unittest.main()
