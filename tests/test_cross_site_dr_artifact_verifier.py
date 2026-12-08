import tempfile
import unittest
from pathlib import Path

from resolver.cross_site_dr import CAPABILITY_KEYS, cross_site_dr_enrollment, evaluate_dr_readiness, load_artifact_verifier


class CrossSiteDrArtifactVerifierTests(unittest.TestCase):
    def test_attestation_dir_verifier(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            marker = Path(root) / "restore-1.sha256"
            digest = "a" * 64
            marker.write_text(digest, encoding="utf-8")
            verifier = load_artifact_verifier(root)
            self.assertIsNotNone(verifier)
            plan = cross_site_dr_enrollment([{
                "plan_id": "dr1",
                "primary_site": "bernolakovo",
                "secondary_site": "malachov",
                "capabilities": dict.fromkeys(CAPABILITY_KEYS, True),
            }])[0]
            tests = [
                {
                    "name": name,
                    "isolated": True,
                    "passed": True,
                    "observed": 1000,
                    "site_id": "malachov",
                    "artifact_id": "restore-1",
                    "sha256": digest,
                    "run_id": "run-1",
                }
                for name in (
                    "config_restore",
                    "database_restore",
                    "manifest_restore",
                    "remote_monitoring",
                    "management_path",
                    "dns_recovery",
                    "control_plane_restore",
                )
            ]
            ready = evaluate_dr_readiness(
                plan,
                {"secondary_capacity_sufficient": True, "observed": 1000, "site_id": "malachov"},
                tests,
                now=1000,
                artifact_verifier=verifier,
            )
            self.assertTrue(ready["ready_for_failover"])
            self.assertTrue(all(t["verified"] for t in ready["tests"]))

    def test_missing_attestation_fails_closed(self):
        self.assertIsNone(load_artifact_verifier(""))
        self.assertIsNone(load_artifact_verifier("/tmp/does-not-exist-dr-attest"))


if __name__ == "__main__":
    unittest.main()
