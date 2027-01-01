"""Verify image inspection decisions with synthetic Docker CLI responses."""
from contextlib import redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("pilot", Path(__file__).with_name("verify-pilot.py"))
pilot = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pilot)


class RunningImagesTests(unittest.TestCase):
    def setUp(self):
        self.images = {"ingress": "example.invalid/ingress@sha256:" + "a" * 64,
                       "control": "example.invalid/control@sha256:" + "b" * 64}
        self.records = [dict(id=digit * 64, project="pilot", service=service, oneOff="False",
                             reference=self.images[service], imageId="sha256:" + digit * 64,
                             state="running", startedAt="2027-01-01T00:00:00Z", health=None)
                        for digit, service in zip("12", self.images)]
        self.second_inspection = None
        self.image_ids = {record["reference"]: record["imageId"] for record in self.records}
        self.revision = "c" * 40

    def inspect(self, expected_revision=None):
        def docker(args, failure_message):
            if args[:3] == ["docker", "container", "ls"]:
                return "\n".join(record["id"] for record in self.records)
            if args[:3] == ["docker", "container", "inspect"]:
                self.assertNotIn(".Config.Env", args[4])
                values = inspections.pop(0)
                return "\n".join(json.dumps(value) for value in values)
            if args[:3] == ["docker", "image", "inspect"]:
                return json.dumps({"id": self.image_ids[args[-1]], "sourceRevision": self.revision})
            self.fail(f"Unexpected inspection command: {args[:3]}")

        inspections = [self.records, self.second_inspection or self.records]
        with patch.object(pilot, "run", side_effect=docker), redirect_stdout(io.StringIO()):
            return pilot.check_running_images("pilot", self.images, expected_revision)

    def test_exact_running_images(self):
        result = self.inspect()
        self.assertEqual(set(result), set(self.images))
        self.assertEqual(result["ingress"],
                         {"imageReference": self.images["ingress"], "imageId": "sha256:" + "1" * 64,
                          "state": "running", "dockerHealth": None, "sourceRevision": self.revision})

    def test_operator_profile_requires_one_digest_pinned_service(self):
        reference = "example.invalid/operator@sha256:" + "a" * 64
        env = Path("/private/operator.env")
        with patch.object(pilot, "run", return_value=json.dumps({"services": {"operator": {"image": reference}}})) as run:
            self.assertEqual(pilot.check_operator_image(env), {"operator": reference})
        self.assertIn(str(pilot.HERE / "compose.operator.yaml"), run.call_args.args[0])
        with patch.object(pilot, "run", return_value=json.dumps({"services": {"operator": {"image": "operator:latest"}}})):
            with self.assertRaisesRegex(pilot.CheckFailed, "immutable digest"):
                pilot.check_operator_image(env)

    def test_expected_source_revision(self):
        self.assertEqual(self.inspect(self.revision)["ingress"]["sourceRevision"], self.revision)
        with self.assertRaisesRegex(pilot.CheckFailed, "expected source revision"):
            self.inspect("d" * 40)
        self.revision = None
        self.assertNotIn("sourceRevision", self.inspect()["ingress"])

    def test_missing_container(self):
        self.records.pop()
        with self.assertRaisesRegex(pilot.CheckFailed, "exactly one container"):
            self.inspect()

    def test_image_id_mismatch(self):
        self.image_ids[self.images["ingress"]] = "sha256:" + "3" * 64
        with self.assertRaisesRegex(pilot.CheckFailed, "image ID.*differs"):
            self.inspect()

    def test_wrong_image_reference(self):
        self.records[0]["reference"] = self.images["control"]
        with self.assertRaisesRegex(pilot.CheckFailed, "configured image reference"):
            self.inspect()

    def test_one_off(self):
        self.records[0]["oneOff"] = "True"
        with self.assertRaisesRegex(pilot.CheckFailed, "unexpected or duplicate"):
            self.inspect()

    def test_unhealthy_container(self):
        self.records[0]["health"] = "unhealthy"
        with self.assertRaisesRegex(pilot.CheckFailed, "nonhealthy"):
            self.inspect()

    def test_container_restart_during_inspection(self):
        self.second_inspection = [dict(self.records[0], startedAt="2027-01-01T00:01:00Z"), self.records[1]]
        with self.assertRaisesRegex(pilot.CheckFailed, "changed during verification"):
            self.inspect()


if __name__ == "__main__":
    unittest.main()
