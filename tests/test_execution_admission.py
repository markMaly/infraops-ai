import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from resolver.execution_admission import (
    POLICY_VERSION,
    claim_execution,
    finalize_execution,
    load_execution_claim,
)


class ExecutionAdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "agent.sqlite"
        self.dispatch = "a" * 64
        self.target = "service:staging-app"
        self.incident = "INC-1"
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
                    ('service:staging-app','INC-1',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','admitted');
                INSERT INTO platform_fences VALUES
                    (7,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                     'service:staging-app','test','single_target','active','INC-1',1);
                INSERT INTO resolver_cases VALUES ('INC-1',1,'dispatching','firing',1);
                """
            )
        self.env = patch.dict(
            os.environ,
            {"INFRAOPS_STAGING": "1", "INFRAOPS_AGENT_DATABASE_UID": "0"},
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        # Hermetic claims must not inherit a host/org shadow bind.
        os.environ.pop("INFRAOPS_OPERATING_MODE", None)
        os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)
        self.stop = patch("resolver.execution_admission.unified_executor_stop_active", return_value=False)
        self.trusted = patch("resolver.execution_admission.trusted_agent_database", return_value=True)
        self.stop.start()
        self.trusted.start()
        self.addCleanup(self.stop.stop)
        self.addCleanup(self.trusted.stop)

    def _claim(self, **overrides):
        params = dict(
            database=self.db,
            dispatch=self.dispatch,
            incident=self.incident,
            generation=1,
            target=self.target,
            fence_token=7,
            operation="start",
            before_state={"ActiveState": "failed", "InvocationID": "pre"},
            executor_id="executor-a",
        )
        params.update(overrides)
        return claim_execution(**params)

    def test_claim_succeeds_once(self):
        first = self._claim()
        self.assertEqual(first["status"], "claimed")
        self.assertEqual(first["policy_version"], POLICY_VERSION)
        second = self._claim(executor_id="executor-b")
        self.assertEqual(second["status"], "rejected")
        self.assertEqual(second["reason"], "duplicate_dispatch")
        self.assertEqual(second["writes"], 0)
        with sqlite3.connect(self.db) as db:
            state = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(state, "executing")
        claim = load_execution_claim(self.db, self.dispatch)
        self.assertEqual(claim["executor_id"], "executor-a")
        self.assertEqual(claim["state"], "executing")

    def test_cas_rejects_non_admitted(self):
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE recovery_reservations SET state='denied' WHERE dispatch=?",
                (self.dispatch,),
            )
        result = self._claim()
        self.assertEqual(result["status"], "rejected")
        self.assertIn("not_admitted", result["reason"])

    def test_stale_fence_rejected(self):
        result = self._claim(fence_token=99)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "stale_or_missing_fence")

    def test_stop_blocks_claim(self):
        with patch("resolver.execution_admission.unified_executor_stop_active", return_value=True):
            result = self._claim()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["writes"], 0)

    def test_concurrent_claim_exactly_one_winner(self):
        results = []
        barrier = threading.Barrier(8)

        def worker(idx):
            barrier.wait()
            results.append(self._claim(executor_id=f"exec-{idx}"))

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(8)))
        claimed = [r for r in results if r.get("status") == "claimed"]
        rejected = [r for r in results if r.get("status") == "rejected"]
        self.assertEqual(len(claimed), 1)
        self.assertEqual(len(rejected), 7)
        self.assertTrue(all(r.get("writes", 0) == 0 for r in rejected))
        with sqlite3.connect(self.db) as db:
            rows = db.execute("SELECT COUNT(*) FROM recovery_execution_claims").fetchone()[0]
            state = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(rows, 1)
        self.assertEqual(state, "executing")

    def test_finalize_releases_fence_on_resolved(self):
        with sqlite3.connect(self.db) as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS recovery_reservation_history(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, incident TEXT,
                    generation INTEGER, dispatch TEXT, state TEXT, observed REAL
                )"""
            )
        self.assertEqual(self._claim()["status"], "claimed")
        with sqlite3.connect(self.db) as db:
            hist = db.execute(
                "SELECT state FROM recovery_reservation_history WHERE dispatch=? ORDER BY seq",
                (self.dispatch,),
            ).fetchall()
        self.assertIn(("executing",), hist)
        done = finalize_execution(
            self.db,
            dispatch=self.dispatch,
            terminal_state="resolved",
            reservation_state="completed",
            case_phase="resolved",
            release_fence=True,
            executor_id="executor-a",
            fence_token=7,
            detail={
                "independent_verified": True,
                "verification": {
                    "dispatch": self.dispatch,
                    "incident": self.incident,
                    "generation": 1,
                    "resource": self.target,
                    "operation": "start",
                    "executor_id": "executor-a",
                    "fence_token": 7,
                    "observed": 1.0,
                    "observed_state": {"ActiveState": "active"},
                },
            },
        )
        self.assertEqual(done["status"], "ok")
        with sqlite3.connect(self.db) as db:
            fence = db.execute(
                "SELECT state FROM platform_fences WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            claim_state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            res_state = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(fence, "released")
        self.assertEqual(claim_state, "resolved")
        self.assertEqual(res_state, "completed")

    def test_finalize_requires_executing_reservation(self):
        self.assertEqual(self._claim()["status"], "claimed")
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE recovery_reservations SET state='admitted' WHERE dispatch=?",
                (self.dispatch,),
            )
        lost = finalize_execution(
            self.db,
            dispatch=self.dispatch,
            terminal_state="resolved",
            reservation_state="completed",
            case_phase="resolved",
            release_fence=True,
            executor_id="executor-a",
            fence_token=7,
            detail={
                "independent_verified": True,
                "verification": {
                    "dispatch": self.dispatch,
                    "incident": self.incident,
                    "generation": 1,
                    "resource": self.target,
                    "operation": "start",
                    "observed": 1.0,
                    "observed_state": {"ActiveState": "active"},
                },
            },
        )
        self.assertEqual(lost["status"], "rejected")
        self.assertEqual(lost["reason"], "reservation_cas_lost")


if __name__ == "__main__":
    unittest.main()
