"""Execution admission and lab mutation safety regressions."""
from __future__ import annotations

from contextlib import closing
import json
import math
import os
import sqlite3
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from resolver.execution_admission import (
    claim_execution,
    ensure_execution_schema,
    finalize_execution,
    reconcile_orphaned_claims,
)
from resolver.lab_multi_step import (
    UNCERTAIN,
    execute_lab_dns_then_app,
    reconcile_all_lab_multi_step,
    reconcile_lab_multi_step,
)
from resolver.lab_rollback_adapters import LabSystemdTransport


def _os_claim_worker(db_path, dispatch, idx, queue):
    """Module-level for multiprocessing spawn pickling on Windows."""
    from unittest.mock import patch
    from resolver.execution_admission import claim_execution

    with patch("resolver.execution_admission.unified_executor_stop_active", return_value=False), patch(
        "resolver.execution_admission.trusted_agent_database", return_value=True
    ):
        out = claim_execution(
            db_path,
            dispatch=dispatch,
            incident="INC-1",
            generation=1,
            target="service:staging-app",
            fence_token=7,
            operation="start",
            before_state={"ActiveState": "failed"},
            executor_id=f"os-{idx}",
        )
    queue.put(out.get("status"))


def _seed_db(path: Path, *, generation=1, phase="dispatching", fence_token=7, dispatch=None, target="service:staging-app"):
    dispatch = dispatch or ("a" * 64)
    with closing(sqlite3.connect(path)) as db, db:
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
            CREATE TABLE recovery_reservation_history(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, incident TEXT,
                generation INTEGER, dispatch TEXT, state TEXT, observed REAL
            );
            """
        )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, "INC-1", generation, dispatch, "admitted"),
        )
        db.execute(
            "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?)",
            (fence_token, dispatch, target, "test", "single_target", "active", "INC-1", generation),
        )
        db.execute(
            "INSERT INTO resolver_cases VALUES (?,?,?,?,?)",
            ("INC-1", generation, phase, "firing", 1),
        )
    return dispatch


class Phase6ExecutionSafetyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "agent.sqlite"
        self.dispatch = _seed_db(self.db)
        self.env = patch.dict(os.environ, {"INFRAOPS_STAGING": "1", "INFRAOPS_AGENT_DATABASE_UID": "0"}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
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
            incident="INC-1",
            generation=1,
            target="service:staging-app",
            fence_token=7,
            operation="start",
            before_state={"ActiveState": "failed", "InvocationID": "pre"},
            executor_id="executor-a",
        )
        params.update(overrides)
        return claim_execution(**params)

    def test_superseded_generation_rejected(self):
        """PR6-AUD-001: old generation cannot claim even if reservation is admitted."""
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "INSERT INTO resolver_cases VALUES ('INC-1',2,'dispatching','firing',1)"
            )
            db.execute(
                "UPDATE recovery_reservations SET generation=1 WHERE dispatch=?",
                (self.dispatch,),
            )
        result = self._claim(generation=1)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "superseded_generation")
        self.assertEqual(result["writes"], 0)
        with closing(sqlite3.connect(self.db)) as db, db:
            claims = db.execute("SELECT COUNT(*) FROM recovery_execution_claims").fetchone()[0]
            state = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(claims, 0)
        self.assertEqual(state, "admitted")

    def test_relative_path_rejected_without_creating_db(self):
        """PR6-AUD-002: relative path never initializes schema."""
        rel = Path(self.db.parent.name) / "relative-agent.sqlite"
        self.assertFalse(rel.exists())
        result = claim_execution(
            database=rel,
            dispatch=self.dispatch,
            incident="INC-1",
            generation=1,
            target="service:staging-app",
            fence_token=7,
            operation="start",
            before_state={"ActiveState": "failed"},
            executor_id="e1",
        )
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "untrusted_database")
        self.assertFalse(rel.exists())
        with self.assertRaises(PermissionError):
            ensure_execution_schema(rel)
        self.assertFalse(rel.exists())

    def test_missing_database_rejected(self):
        missing = self.db.parent / "missing.sqlite"
        result = self._claim(database=missing)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "untrusted_database")
        self.assertFalse(missing.exists())

    def test_invalid_clock_and_nan_before_state(self):
        bad_clock = self._claim(now=float("nan"))
        self.assertEqual(bad_clock["reason"], "invalid_clock")
        bad_state = self._claim(before_state={"x": float("inf")})
        self.assertEqual(bad_state["reason"], "invalid_before_state")

    def test_conflicting_unresolved_reservation_blocks(self):
        other = "b" * 64
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                ("service:staging-app", "INC-2", 1, other, "quarantined"),
            )
        result = self._claim()
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "conflicting_reservation")

    def test_multiprocess_style_separate_connections(self):
        results = []
        barrier = threading.Barrier(4)

        def worker(idx):
            barrier.wait()
            results.append(self._claim(executor_id=f"proc-{idx}"))

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(worker, range(4)))
        self.assertEqual(sum(1 for r in results if r["status"] == "claimed"), 1)
        self.assertTrue(all(r.get("writes", 0) == 0 for r in results if r["status"] != "claimed"))

    def test_os_process_pool_claim_single_winner(self):
        import multiprocessing as mp

        ctx = mp.get_context("spawn")
        queue = ctx.Queue()
        procs = [
            ctx.Process(target=_os_claim_worker, args=(str(self.db), self.dispatch, i, queue))
            for i in range(4)
        ]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=30)
            self.assertEqual(p.exitcode, 0)
        statuses = [queue.get(timeout=1) for _ in range(4)]
        self.assertEqual(statuses.count("claimed"), 1)
        self.assertEqual(statuses.count("rejected"), 3)

    def test_concurrent_first_enrollment_schema_race(self):
        """Concurrent ensure must not raise partial-ledger under first enrollment."""
        errors = []
        barrier = threading.Barrier(8)

        def worker(_idx):
            barrier.wait()
            try:
                ensure_execution_schema(self.db)
            except Exception as exc:  # noqa: BLE001 - collect any failure
                errors.append(exc)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(worker, range(8)))
        self.assertEqual(errors, [])
        with closing(sqlite3.connect(self.db)) as db, db:
            names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertIn("recovery_execution_claims", names)
        self.assertIn("recovery_execution_journal", names)

    def test_claim_rejects_stable_partial_ledger(self):
        """Partial safety ledger must reject claim without crashing the worker."""
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                """CREATE TABLE recovery_execution_claims(
                    dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT,
                    fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT,
                    policy_version TEXT, state TEXT, observed REAL)"""
            )
        result = self._claim()
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result["reason"], "missing_safety_ledger")
        self.assertEqual(result["writes"], 0)
        with closing(sqlite3.connect(self.db)) as db, db:
            names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn("recovery_execution_journal", names)

    def test_finalize_rejects_arbitrary_terminal_and_requires_executor(self):
        self.assertEqual(self._claim()["status"], "claimed")
        bad = finalize_execution(
            self.db,
            dispatch=self.dispatch,
            terminal_state="completed",
            reservation_state="completed",
            case_phase="resolved",
            executor_id="executor-a",
        )
        self.assertEqual(bad["status"], "rejected")
        self.assertEqual(bad["reason"], "invalid_terminal")
        missing = finalize_execution(
            self.db,
            dispatch=self.dispatch,
            terminal_state="resolved",
            reservation_state="completed",
            case_phase="resolved",
            release_fence=True,
        )
        self.assertEqual(missing["status"], "rejected")
        self.assertEqual(missing["reason"], "executor_id_required")
        mismatch = finalize_execution(
            self.db,
            dispatch=self.dispatch,
            terminal_state="resolved",
            reservation_state="completed",
            case_phase="resolved",
            executor_id="other",
            release_fence=True,
            fence_token=7,
        )
        self.assertEqual(mismatch["status"], "rejected")
        self.assertEqual(mismatch["reason"], "executor_mismatch")

    def test_startup_orphan_claim_quarantine(self):
        self.assertEqual(self._claim()["status"], "claimed")
        out = reconcile_orphaned_claims(self.db, startup_instance_id="startup-1")
        self.assertEqual(out["status"], "ok")
        self.assertIn(self.dispatch, out["quarantined"])
        self.assertFalse(out["replay"])
        with closing(sqlite3.connect(self.db)) as db, db:
            claim_state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            res_state = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(claim_state, "quarantined")
        self.assertEqual(res_state, "quarantined")
        with closing(sqlite3.connect(self.db)) as db, db:
            phase = db.execute(
                "SELECT phase FROM resolver_cases WHERE id='INC-1' AND generation=1"
            ).fetchone()[0]
        self.assertEqual(phase, "escalated")


class Phase6LabMutationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "lab.sqlite"
        self.db.touch()
        self.dispatch = "b" * 64
        self.env = patch.dict(os.environ, {"INFRAOPS_STAGING": "1"})
        self.env.start()
        self.addCleanup(self.env.stop)
        os.environ.pop("INFRAOPS_OPERATING_MODE", None)
        os.environ.pop("INFRAOPS_PRODUCTION_CONFIG", None)
        self.stop = patch("resolver.lab_multi_step.unified_executor_stop_active", return_value=False)
        self.stop.start()
        self.addCleanup(self.stop.stop)

    def test_transport_exception_is_uncertain_not_zero_writes(self):
        class Boom:
            def start(self, dispatch):
                raise TimeoutError("lost after dispatch")

            def read(self):
                return {"ActiveState": "unknown"}

        result = execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=lambda: True,
            app_transport=Boom(),
            stop=lambda: False,
        )
        self.assertEqual(result["status"], "quarantined")
        self.assertEqual(result["mutation_outcome"], UNCERTAIN)
        self.assertIsNone(result["writes"])
        recon = reconcile_lab_multi_step(self.db, self.dispatch)
        self.assertEqual(recon["status"], "quarantined")
        self.assertFalse(recon["replay"])

    def test_final_dns_recheck_blocks_mutation(self):
        calls = {"n": 0}

        def dns():
            calls["n"] += 1
            return calls["n"] == 1  # first ok, final fails

        app = LabSystemdTransport()
        result = execute_lab_dns_then_app(
            database=self.db,
            dispatch=self.dispatch,
            dns_peer_healthy=dns,
            app_transport=app,
            stop=lambda: False,
        )
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["reason"], "dns_peer_unhealthy_final")
        self.assertEqual(result["writes"], 0)
        self.assertEqual(app.read()["ActiveState"], "inactive")

    def test_crash_running_executing_without_interrupt_flag(self):
        """PR6-AUD-004: real crash shape — running plan + executing marker."""
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                """CREATE TABLE lab_multi_step_plans(
                    dispatch TEXT PRIMARY KEY, plan_id TEXT, status TEXT, created REAL)"""
            )
            db.execute(
                """CREATE TABLE lab_multi_step_markers(
                    dispatch TEXT, step_id TEXT, status TEXT, observed REAL,
                    PRIMARY KEY(dispatch, step_id))"""
            )
            db.execute(
                "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
                (self.dispatch, "lab-dns-then-app-v1", "running", 1.0),
            )
            db.execute(
                "INSERT INTO lab_multi_step_markers VALUES (?,?,?,?)",
                (self.dispatch, "dns_peer_verify", "verified", 1.0),
            )
            db.execute(
                "INSERT INTO lab_multi_step_markers VALUES (?,?,?,?)",
                (self.dispatch, "app_start", "executing", 1.0),
            )
        out = reconcile_all_lab_multi_step(self.db)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["plans"][0]["status"], "quarantined")
        self.assertFalse(out["plans"][0]["replay"])


if __name__ == "__main__":
    unittest.main()
