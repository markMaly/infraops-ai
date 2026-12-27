"""Post-mutation verification and verified-only recovery finalization."""
from __future__ import annotations

from contextlib import closing, nullcontext
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import resolver.execution_admission as admission
import resolver.production_device_adapters as adapters
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from tests.helpers.claim_environment import hermetic_claim_env, install_hermetic_claim_env


class VerifiedRecoveryFinalizationTests(unittest.TestCase):
    def setUp(self):
        install_hermetic_claim_env(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-finalize-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.db = self.base / "agent.sqlite"
        self.dispatch = "a" * 64
        self.device = "app1"
        self.unit = "app.service"
        previous_umask = os.umask(0o077)
        self.addCleanup(os.umask, previous_umask)
        self.db.touch()
        os.chmod(self.db, 0o600)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.executescript(
                """
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE resolver_cases(
                    id TEXT NOT NULL, generation INTEGER NOT NULL, phase TEXT,
                    grafana TEXT, attempts INTEGER, operation TEXT, detail TEXT,
                    fingerprint TEXT, PRIMARY KEY(id, generation));
                CREATE TABLE recovery_reservations(
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT PRIMARY KEY, state TEXT);
                CREATE TABLE recovery_reservation_history(
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT, observed REAL);
                CREATE TABLE platform_fences(
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT,
                    scope TEXT, state TEXT, incident TEXT, generation INTEGER);
                CREATE TABLE staging_learning(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT, evidence TEXT, observed REAL);
                CREATE TABLE jira_outbox(
                    id INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT, generation INTEGER,
                    action TEXT, payload TEXT, status TEXT, observed REAL,
                    operation_id TEXT, correlation_id TEXT);
                CREATE TABLE resolver_outcomes(
                    incident TEXT, generation INTEGER, fingerprint TEXT, outcome TEXT, attempts INTEGER,
                    operation TEXT, detail TEXT, created REAL, PRIMARY KEY(incident, generation));
                CREATE TABLE resolver_memory(
                    id TEXT PRIMARY KEY, incident TEXT, fingerprint TEXT, runbook TEXT,
                    evidence TEXT, created REAL);
                """
            )
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
            db.execute(
                """INSERT INTO resolver_cases
                   (id,generation,phase,grafana,attempts,operation,detail,fingerprint)
                   VALUES (?,?,?,?,?,?,?,?)""",
                ("INC-P21-F", 1, "dispatching", "firing", 1, None, None, "fp-finalize"),
            )
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                ("service:app1", "INC-P21-F", 1, self.dispatch, "claimed"),
            )
            db.execute(
                """INSERT INTO recovery_reservation_history
                   (target,incident,generation,dispatch,state,observed)
                   VALUES (?,?,?,?,?,?)""",
                ("service:app1", "INC-P21-F", 1, self.dispatch, "claimed", time.time()),
            )
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?)",
                (9, self.dispatch, "service:app1", "test", "single_target", "active", "INC-P21-F", 1),
            )
        trust = patch.object(admission, "trusted_agent_database", return_value=True) if os.name == "nt" else nullcontext()
        with trust:
            admission.ensure_execution_schema(self.db)

    def test_mark_execution_verifying_cas_and_idempotent(self):
        with hermetic_claim_env(), patch.object(
            admission, "unified_executor_stop_active", return_value=False
        ), patch.object(admission, "trusted_agent_database", return_value=True):
            claim = admission.claim_execution(
                self.db,
                dispatch=self.dispatch,
                incident="INC-P21-F",
                generation=1,
                target="service:app1",
                fence_token=9,
                operation="start",
                before_state={"ActiveState": "failed"},
                executor_id="finalize-exec:1",
            )
            self.assertEqual(claim["status"], "claimed", claim)
            marked = admission.mark_execution_verifying(
                self.db,
                dispatch=self.dispatch,
                executor_id="finalize-exec:1",
                fence_token=9,
                detail={"mutation": {"outcome": "confirmed_applied"}},
            )
            self.assertEqual(marked["status"], "ok")
            self.assertFalse(marked.get("idempotent"))
            again = admission.mark_execution_verifying(
                self.db,
                dispatch=self.dispatch,
                executor_id="finalize-exec:1",
                fence_token=9,
            )
        self.assertEqual(again["status"], "ok")
        self.assertTrue(again.get("idempotent"))
        with closing(sqlite3.connect(self.db)) as db, db:
            claim_state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            res_state = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            fence = db.execute(
                "SELECT state FROM platform_fences WHERE token=?",
                (9,),
            ).fetchone()[0]
            case = db.execute(
                "SELECT phase FROM resolver_cases WHERE id=?",
                ("INC-P21-F",),
            ).fetchone()[0]
        self.assertEqual(claim_state, "verifying")
        self.assertEqual(res_state, "verifying")
        self.assertEqual(fence, "active")
        self.assertEqual(case, "verifying")

    def test_verified_finalize_from_verifying_releases_fence(self):
        with hermetic_claim_env(), patch.object(
            admission, "unified_executor_stop_active", return_value=False
        ), patch.object(admission, "trusted_agent_database", return_value=True):
            claim = admission.claim_execution(
                self.db,
                dispatch=self.dispatch,
                incident="INC-P21-F",
                generation=1,
                target="service:app1",
                fence_token=9,
                operation="start",
                before_state={"ActiveState": "failed"},
                executor_id="finalize-exec:2",
            )
            self.assertEqual(claim["status"], "claimed", claim)
            admission.mark_execution_verifying(
                self.db,
                dispatch=self.dispatch,
                executor_id="finalize-exec:2",
                fence_token=9,
                detail={"mutation": {"outcome": "confirmed_applied"}},
            )
            evidence = {
                "dispatch": self.dispatch,
                "incident": "INC-P21-F",
                "generation": 1,
                "resource": "service:app1",
                "operation": "start",
                "executor_id": "finalize-exec:2",
                "fence_token": 9,
                "observed": time.time(),
                "observed_state": {"ActiveState": "active"},
                "ok": True,
                "source": "independent_observe",
            }
            final = admission.finalize_execution(
                self.db,
                dispatch=self.dispatch,
                executor_id="finalize-exec:2",
                outcome="verified_automatic_repair",
                fence_token=9,
                detail={
                    "applied": True,
                    "independent_verified": True,
                    "verification": evidence,
                },
            )
        self.assertEqual(final["status"], "ok")
        self.assertEqual(final["outcome"], "verified_automatic_repair")
        with closing(sqlite3.connect(self.db)) as db, db:
            claim_state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            fence = db.execute(
                "SELECT state FROM platform_fences WHERE token=?",
                (9,),
            ).fetchone()[0]
        self.assertEqual(claim_state, "resolved")
        self.assertEqual(fence, "released")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_production_success_helper_rejects_applied_alone(self):
        self.assertFalse(
            adapters._production_write_verified({"status": "ok", "outcome": "ambiguous_mutation"})
        )
        self.assertFalse(
            adapters._production_write_verified({"status": "ok"})
        )
        self.assertTrue(
            adapters._production_write_verified(
                {"status": "ok", "outcome": "verified_automatic_repair"}
            )
        )

    def test_finalize_retry_recovers_from_database_locked(self):
        calls = {"n": 0}

        def flaky_finalize(claim, **kwargs):
            calls["n"] += 1
            if calls["n"] < 3:
                return {"status": "rejected", "reason": "database_locked"}
            return {"status": "ok", "outcome": "verified_automatic_repair"}

        with patch.object(adapters, "_finalize_production_write", side_effect=flaky_finalize):
            final = adapters._finalize_production_write_retrying(
                {"status": "claimed", "dispatch": self.dispatch, "executor_id": "x"},
                applied=True,
                fence_token=9,
                dispatched=True,
                delay_s=0.0,
            )
        self.assertEqual(final["status"], "ok")
        self.assertEqual(calls["n"], 3)

    def test_independent_verify_retries_until_active(self):
        seen = {"n": 0}

        def flaky_verify():
            seen["n"] += 1
            if seen["n"] < 3:
                return {"ok": False, "ActiveState": "failed", "InvocationID": "inv-before"}
            return {"ActiveState": "active", "InvocationID": "inv-after"}

        ok, evidence, learning, jira = adapters._evaluate_independent_verify(
            {
                "dispatch": self.dispatch,
                "incident": "INC-P21-F",
                "generation": 1,
                "target": "service:app1",
                "operation": "start",
                "executor_id": "finalize-exec:1",
            },
            verify=flaky_verify,
            fence_token=9,
            applied=True,
            attempts=5,
            delay_s=0.0,
        )
        self.assertTrue(ok)
        self.assertEqual(seen["n"], 3)
        self.assertEqual(evidence["observed_state"]["ActiveState"], "active")
        self.assertIsNotNone(learning)
        self.assertIsNotNone(jira)


if __name__ == "__main__":
    unittest.main()
