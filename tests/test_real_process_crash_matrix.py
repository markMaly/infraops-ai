"""PR7-AUD-014: terminate a real child process at durable checkpoints.

SystemExit inside a request thread is not acceptance. This harness starts an
isolated child, waits for a checkpoint hit file, then SIGTERM/kill the OS
process and reconciles durable state without replay.
"""
from __future__ import annotations

import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path
from unittest.mock import patch


class RealProcessCrashMatrixTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "agent.sqlite"
        self.data = self.root / "data"
        self.data.mkdir()
        self.dispatch = "c" * 64
        with sqlite3.connect(self.db) as db:
            db.executescript(
                """
                CREATE TABLE recovery_reservations(
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT
                );
                CREATE TABLE platform_fences(
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                    scope TEXT, state TEXT, incident TEXT, generation INTEGER
                );
                CREATE TABLE resolver_cases(
                    id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER
                );
                INSERT INTO recovery_reservations VALUES
                    ('service:staging-app','INC-CRASH',1,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc','admitted');
                INSERT INTO platform_fences VALUES
                    (7,'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                     'service:staging-app','test','single_target','active','INC-CRASH',1);
                INSERT INTO resolver_cases VALUES ('INC-CRASH',1,'dispatching','firing',1);
                """
            )
        self.env = patch.dict(
            os.environ,
            {
                "INFRAOPS_STAGING": "1",
                "INFRAOPS_STAGING_DATA": str(self.data),
                "INFRAOPS_AGENT_DATABASE_UID": "0",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("INFRAOPS_OPERATING_MODE", None)
        os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)

    def test_kill_after_durable_claim_then_reconcile(self):
        root = Path(__file__).resolve().parents[1]
        script = self.root / "crash_child.py"
        script.write_text(
            textwrap.dedent(
                f"""
                import os, sys, time
                from pathlib import Path
                from unittest.mock import patch
                os.environ["INFRAOPS_STAGING"] = "1"
                os.environ["INFRAOPS_STAGING_DATA"] = {str(self.data)!r}
                os.environ["INFRAOPS_AGENT_DATABASE_UID"] = "0"
                os.environ.pop("INFRAOPS_OPERATING_MODE", None)
                os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)
                sys.path.insert(0, {str(root)!r})
                from resolver.execution_admission import claim_execution
                from staging.crash_checkpoints import arm, hit
                db = Path(sys.argv[1])
                dispatch = sys.argv[2]
                arm("after_execution_claim")
                with patch("resolver.execution_admission.unified_executor_stop_active", return_value=False), \\
                     patch("resolver.execution_admission.trusted_agent_database", return_value=True):
                    result = claim_execution(
                        db,
                        dispatch=dispatch,
                        incident="INC-CRASH",
                        generation=1,
                        target="service:staging-app",
                        fence_token=7,
                        operation="start",
                        before_state={{"ActiveState": "failed", "InvocationID": "pre"}},
                        executor_id=f"child:{{os.getpid()}}",
                    )
                if result.get("status") != "claimed":
                    raise SystemExit("claim_failed:" + str(result))
                # Signal harness that durable claim exists, then sleep until killed.
                hit("after_execution_claim")
                while True:
                    time.sleep(0.2)
                """
            ),
            encoding="utf-8",
        )
        proc = subprocess.Popen(
            [sys.executable, str(script), str(self.db), self.dispatch],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        hit_file = self.data / "crash_checkpoints" / "hit-after_execution_claim"
        deadline = time.time() + 20
        while time.time() < deadline and not hit_file.is_file():
            if proc.poll() is not None:
                out, err = proc.communicate(timeout=2)
                self.fail(f"child exited early rc={proc.returncode} stderr={err}")
            time.sleep(0.05)
        self.assertTrue(hit_file.is_file(), "checkpoint hit not observed")
        with sqlite3.connect(self.db) as db:
            state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(state, "executing")

        # Terminate the real OS process (not SystemExit in a thread).
        if os.name == "nt":
            proc.kill()
        else:
            os.kill(proc.pid, signal.SIGKILL)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        self.assertIsNotNone(proc.poll())
        self.assertNotEqual(proc.returncode, 0)
        if proc.stdout:
            proc.stdout.close()
        if proc.stderr:
            proc.stderr.close()

        from resolver.execution_admission import claim_execution, reconcile_orphaned_claims

        with patch("resolver.execution_admission.trusted_agent_database", return_value=True):
            out = reconcile_orphaned_claims(self.db, startup_instance_id="restart-kill-1")
        self.assertEqual(out["status"], "ok")
        self.assertIn(self.dispatch, out["quarantined"])
        self.assertFalse(out["replay"])
        with patch("resolver.execution_admission.unified_executor_stop_active", return_value=False), patch(
            "resolver.execution_admission.trusted_agent_database", return_value=True
        ):
            again = claim_execution(
                self.db,
                dispatch=self.dispatch,
                incident="INC-CRASH",
                generation=1,
                target="service:staging-app",
                fence_token=7,
                operation="start",
                before_state={"ActiveState": "failed", "InvocationID": "pre"},
                executor_id="restarted",
            )
        self.assertEqual(again["status"], "rejected")
        self.assertEqual(again["reason"], "duplicate_dispatch")
        self.assertEqual(again["writes"], 0)


if __name__ == "__main__":
    unittest.main()
