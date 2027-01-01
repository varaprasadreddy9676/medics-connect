"""Exercise the release consistency check with synthetic reports."""
import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("release", Path(__file__).with_name("check-pilot-release-evidence.py"))
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)


class ReleaseEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.revision = "a" * 40
        roles = ("ingress", "control", "capture_worker", "dispatcher")
        self.inventory = {"sourceRevision": self.revision, "route": "direct",
                          "images": {role: {"ociDigest": "sha256:" + "b" * 64} for role in roles}}
        self.running = {"route": "direct", "services": {
            role: {"imageReference": f"example.invalid/{role}@sha256:" + "b" * 64,
                   "imageId": "sha256:" + "c" * 64, "state": "running", "dockerHealth": None,
                   "sourceRevision": self.revision}
            for role in roles}}
        self.preflight = {"sourceRevision": self.revision, "workingTreeHasChanges": False, "passed": True,
                          "stages": [{"name": stage, "outcome": "PASS"} for stage in release.PREFLIGHT_STAGES]}
        self.candidate = {"version": "0.2.1", "sourceRevision": self.revision, "sourceRevisionVerified": True,
                          "artifacts": [{"file": name, "byteLength": 120, "sha256": "d" * 64, "signerThumbprint": "E" * 40}
                                        for name in release.INSTALLER_FILES]}
        self.installer = {"outcome": "passed", "cleanup": "passed", "failedStage": None,
                          "baseline": self.candidate, "upgrade": None,
                          "completedStages": ["install", "repair", "uninstall", "reinstall"]}

    def check(self):
        return release.check_reports(self.inventory, self.running, self.preflight, self.installer, "0.2.1", "e" * 40)

    def test_same_release_and_successful_upgrade(self):
        self.assertEqual(self.check(), (self.revision, "direct", 4))
        self.installer["upgrade"] = self.candidate
        self.installer["baseline"] = {"version": "0.2.0", "sourceRevisionVerified": False}
        self.installer["completedStages"].insert(1, "upgrade")
        self.assertEqual(self.check(), (self.revision, "direct", 4))

    def test_exported_operator_requires_matching_evidence_from_separate_project(self):
        digest = "sha256:" + "b" * 64
        self.inventory["images"]["operator"] = {"ociDigest": digest}
        with self.assertRaisesRegex(release.EvidenceRefused, "running cloud roles"):
            self.check()

        self.running["services"]["operator"] = {
            **self.running["services"]["control"], "imageReference": "example.invalid/operator@" + digest}
        self.running["project"] = "device-connect-private"
        self.running["operatorProject"] = "device-connect-private"
        with self.assertRaisesRegex(release.EvidenceRefused, "own Compose project"):
            self.check()

        self.running["operatorProject"] = "device-connect-operator"
        self.assertEqual(self.check(), (self.revision, "direct", 5))
        self.running["services"]["operator"]["imageReference"] = "example.invalid/operator@sha256:" + "e" * 64
        with self.assertRaisesRegex(release.EvidenceRefused, "operator"):
            self.check()

    def test_rejects_different_running_digest(self):
        self.running["services"]["control"]["imageReference"] = "example.invalid/control@sha256:" + "e" * 64
        with self.assertRaisesRegex(release.EvidenceRefused, "control"):
            self.check()

    def test_rejects_missing_source_label(self):
        self.running["services"]["ingress"].pop("sourceRevision")
        with self.assertRaisesRegex(release.EvidenceRefused, "ingress"):
            self.check()

    def test_rejects_dirty_windows_preflight(self):
        self.preflight["workingTreeHasChanges"] = True
        with self.assertRaisesRegex(release.EvidenceRefused, "modified"):
            self.check()

    def test_rejects_two_artifacts_signed_by_the_same_unapproved_certificate(self):
        for artifact in self.candidate["artifacts"]:
            artifact["signerThumbprint"] = "a" * 40
        with self.assertRaisesRegex(release.EvidenceRefused, "approved Windows signer"):
            self.check()

    def test_rejects_unverified_installed_revision(self):
        self.candidate["sourceRevisionVerified"] = False
        with self.assertRaisesRegex(release.EvidenceRefused, "different release"):
            self.check()

    def test_rejects_repeated_report_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "evidence.json"
            path.write_text('{"schemaVersion": "1.0", "schemaVersion": "1.0"}')
            with self.assertRaisesRegex(release.EvidenceRefused, "repeated field"):
                release.load_report(path)


if __name__ == "__main__":
    unittest.main()
