"""The real-time recovery CI gate must read unittest's stderr summary."""
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class RealtimeRecoveryGateTests(unittest.TestCase):
    def test_combined_log_keeps_the_ok_summary_that_stdout_tee_drops(self):
        command = [
            "python3", "-m", "unittest",
            "tests.test_recovery_lifecycle_events.RecoveryLifecycleEventTests.test_nas_restore_reevaluates_without_authorizing_execution",
            "-v",
        ]
        env = dict(**{key: value for key, value in __import__("os").environ.items()})
        env["INFRAOPS_DEPLOYMENT"] = "test"
        env["PYTHONPATH"] = "tests:."
        with tempfile.TemporaryDirectory() as tmp:
            stdout_only = Path(tmp) / "stdout.log"
            combined = Path(tmp) / "combined.log"
            piped = subprocess.run(
                command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            stdout_only.write_text(piped.stdout, encoding="utf-8")
            self.assertEqual(piped.returncode, 0, piped.stderr)
            self.assertNotIn("OK", stdout_only.read_text(encoding="utf-8"))
            combined.write_text(piped.stdout + piped.stderr, encoding="utf-8")
            self.assertIn("OK", combined.read_text(encoding="utf-8"))
            self.assertNotIn("skipped", combined.read_text(encoding="utf-8"))

    def test_workflow_records_unittest_stderr_before_requiring_ok(self):
        text = (ROOT / ".github" / "workflows" / "resolver-tests.yml").read_text(encoding="utf-8")
        step = text.split("realtime-recovery:", 1)[1].split("trusted-release-finalize:", 1)[0]
        self.assertIn("python3 -m unittest tests.test_recovery_realtime_pipeline -v > realtime-recovery.log 2>&1", step)
        self.assertIn('grep -q "OK" realtime-recovery.log', step)
        self.assertIn('grep -E "skipped" realtime-recovery.log', step)
        self.assertNotIn("| tee realtime-recovery.log", step)
