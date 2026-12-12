"""PR5/PR6-AUD-010: real process exit after durable claim, then reconcile.

Uses an actual child process (not interrupt_after) that commits an executing
claim and exits. Parent reconciles without replaying mutation.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch


class ProcessCrashReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "agent.sqlite"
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
            {"INFRAOPS_STAGING": "1", "INFRAOPS_AGENT_DATABASE_UID": "0"},
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("INFRAOPS_OPERATING_MODE", None)
        os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)

    def test_child_process_claim_then_exit_quarantines_without_replay(self):
        root = Path(__file__).resolve().parents[1]
        script = self.root / "crash_child.py"
        script.write_text(
            textwrap.dedent(
                f"""
                import os, sys
                from pathlib import Path
                from unittest.mock import patch
                os.environ["INFRAOPS_STAGING"] = "1"
                os.environ["INFRAOPS_AGENT_DATABASE_UID"] = "0"
                os.environ.pop("INFRAOPS_OPERATING_MODE", None)
                os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)
                sys.path.insert(0, {str(root)!r})
                from resolver.execution_admission import claim_execution
                db = Path(sys.argv[1])
                dispatch = sys.argv[2]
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
                        before_state={{"ActiveState": "failed"}},
                        executor_id=f"child:{{os.getpid()}}",
                    )
                if result.get("status") != "claimed":
                    raise SystemExit("claim_failed:" + str(result))
                raise SystemExit(42)
                """
            ),
            encoding="utf-8",
        )
        proc = subprocess.run(
            [sys.executable, str(script), str(self.db), self.dispatch],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 42, msg=proc.stderr)
        with sqlite3.connect(self.db) as db:
            state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            res = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(state, "executing")
        self.assertEqual(res, "executing")

        from resolver.execution_admission import claim_execution, reconcile_orphaned_claims

        with patch("resolver.execution_admission.trusted_agent_database", return_value=True):
            out = reconcile_orphaned_claims(self.db, startup_instance_id="restart-1")
        self.assertEqual(out["status"], "ok")
        self.assertIn(self.dispatch, out["quarantined"])
        self.assertFalse(out["replay"])
        with sqlite3.connect(self.db) as db:
            claim_state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            res_state = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            count = db.execute("SELECT COUNT(*) FROM recovery_execution_claims").fetchone()[0]
        self.assertEqual(claim_state, "quarantined")
        self.assertEqual(res_state, "quarantined")
        self.assertEqual(count, 1)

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
                before_state={"ActiveState": "failed"},
                executor_id="restarted",
            )
        self.assertEqual(again["status"], "rejected")
        self.assertEqual(again["reason"], "duplicate_dispatch")
        self.assertEqual(again["writes"], 0)


if __name__ == "__main__":
    unittest.main()
