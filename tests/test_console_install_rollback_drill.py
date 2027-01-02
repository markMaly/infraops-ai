"""Hermetic install, upgrade, and rollback drills. Does not deploy."""
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ConsoleInstallRollbackDrillTests(unittest.TestCase):
    def test_install_requires_candidate_sha_and_does_not_apply(self):
        proc = subprocess.run(["bash", str(ROOT / "deploy" / "install.sh")], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)
        bad = subprocess.run(["bash", str(ROOT / "deploy" / "install.sh"), "not-a-sha"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 2)

    def test_rollback_requires_backup_and_manifest(self):
        proc = subprocess.run(["bash", str(ROOT / "deploy" / "rollback.sh")], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)

    def test_upgrade_entrypoint_and_restart_scripts_exist(self):
        self.assertTrue((ROOT / "upgrades" / "upgrade-infraops-v238.py").is_file())
        self.assertTrue((ROOT / "scripts" / "build_ui.py").is_file())
        self.assertTrue((ROOT / "deploy" / "install.sh").is_file())
        self.assertTrue((ROOT / "deploy" / "rollback.sh").is_file())
        self.assertIn("production_go", (ROOT / "docs" / "architecture" / "operations-workspace.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
