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
        return release.check_reports(self.inventory, self.running, self.preflight, self.installer, "0.2.1")

    def test_same_release_and_successful_upgrade(self):
        self.assertEqual(self.check(), (self.revision, "direct", 4))
        self.installer["upgrade"] = self.candidate
        self.installer["baseline"] = {"version": "0.2.0", "sourceRevisionVerified": False}
        self.installer["completedStages"].insert(1, "upgrade")
        self.assertEqual(self.check(), (self.revision, "direct", 4))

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
