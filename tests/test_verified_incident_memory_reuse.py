"""Reuse verified incident memory across matching incidents."""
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
from resolver.infrastructure_knowledge import infrastructure_knowledge
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.runbook_learning import runbook_performance
from tests.helpers.claim_environment import hermetic_claim_env, install_hermetic_claim_env


class VerifiedIncidentMemoryReuseTests(unittest.TestCase):
    def setUp(self):
        install_hermetic_claim_env(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-memory-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.db = self.base / "agent.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.fingerprint = "fp-memory-reuse"
        self.device = "app1"
        self.dispatch1 = "1" * 64
        self.dispatch2 = "2" * 64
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
                    operation TEXT, detail TEXT, created REAL,
                    PRIMARY KEY(incident, generation, outcome));
                CREATE TABLE resolver_memory(
                    id TEXT PRIMARY KEY, incident TEXT, fingerprint TEXT, runbook TEXT,
                    evidence TEXT, created REAL);
                CREATE TABLE resolver_episodes(
                    incident TEXT, generation INTEGER, fingerprint TEXT, outcome TEXT,
                    started REAL, ended REAL, PRIMARY KEY(incident, generation));
                """
            )
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        trust = patch.object(admission, "trusted_agent_database", return_value=True) if os.name == "nt" else nullcontext()
        with trust:
            admission.ensure_execution_schema(self.db)

    def _seed_case(self, incident, generation, dispatch, fence_token):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                """INSERT INTO resolver_cases
                   (id,generation,phase,grafana,attempts,operation,detail,fingerprint)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (incident, generation, "dispatching", "firing", 1, None, None, self.fingerprint),
            )
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                ("service:app1", incident, generation, dispatch, "claimed"),
            )
            db.execute(
                """INSERT INTO recovery_reservation_history
                   (target,incident,generation,dispatch,state,observed)
                   VALUES (?,?,?,?,?,?)""",
                ("service:app1", incident, generation, dispatch, "claimed", time.time()),
            )
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?)",
                (fence_token, dispatch, "service:app1", "test", "single_target", "active", incident, generation),
            )

    def _finalize_verified(self, incident, generation, dispatch, fence_token, executor_id):
        evidence = {
            "dispatch": dispatch,
            "incident": incident,
            "generation": generation,
            "resource": "service:app1",
            "operation": "start",
            "executor_id": executor_id,
            "fence_token": fence_token,
            "observed": time.time(),
            "observed_state": {"ActiveState": "active"},
            "ok": True,
            "source": "independent_observe",
        }
        with hermetic_claim_env(), patch.object(
            admission, "unified_executor_stop_active", return_value=False
        ), patch.object(admission, "trusted_agent_database", return_value=True):
            claim = admission.claim_execution(
                self.db,
                dispatch=dispatch,
                incident=incident,
                generation=generation,
                target="service:app1",
                fence_token=fence_token,
                operation="start",
                before_state={"ActiveState": "failed"},
                executor_id=executor_id,
            )
            self.assertEqual(claim.get("status"), "claimed", claim)
            admission.mark_execution_verifying(
                self.db,
                dispatch=dispatch,
                executor_id=executor_id,
                fence_token=fence_token,
                detail={"mutation": {"outcome": "confirmed_applied"}},
            )
            final = admission.finalize_execution(
                self.db,
                dispatch=dispatch,
                executor_id=executor_id,
                outcome="verified_automatic_repair",
                detail={
                    "applied": True,
                    "independent_verified": True,
                    "verification": evidence,
                    "mutation": {"outcome": "confirmed_applied"},
                },
                fence_token=fence_token,
            )
        self.assertEqual(final.get("status"), "ok", final)
        self.assertEqual(final.get("outcome"), "verified_automatic_repair")

    def test_same_type_twice_reuses_incident_memory(self):
        # First occurrence of this alert type → durable Incident Memory.
        self._seed_case("INC-MEM-1", 1, self.dispatch1, 21)
        self._finalize_verified("INC-MEM-1", 1, self.dispatch1, 21, "mem-exec:1")

        now = time.time()
        with closing(sqlite3.connect(self.db)) as db, db:
            row = db.execute(
                "SELECT fingerprint,runbook,created FROM resolver_memory WHERE incident=?",
                ("INC-MEM-1",),
            ).fetchone()
            outcome = db.execute(
                "SELECT outcome,created FROM resolver_outcomes WHERE incident=?",
                ("INC-MEM-1",),
            ).fetchone()
            self.assertEqual(row[0], self.fingerprint)
            self.assertEqual(row[1], "verified_automatic_repair")
            self.assertEqual(outcome[0], "verified_repair")
            # Shape memory for runbook_performance reuse gate (alloy_start).
            # sample[1] must be <= outcome.created + 5.
            evidence1 = json.dumps(
                {
                    "runbook": "alloy_start",
                    "operation": "start",
                    "running": True,
                    "sample": [1, float(outcome[1]) - 1],
                }
            )
            db.execute(
                "UPDATE resolver_memory SET runbook=?, evidence=? WHERE incident=?",
                ("alloy_start", evidence1, "INC-MEM-1"),
            )
            # Episode window must contain memory.created for knowledge reuse.
            db.execute(
                """INSERT OR REPLACE INTO resolver_episodes
                   (incident,generation,fingerprint,outcome,started,ended)
                   VALUES (?,?,?,?,?,?)""",
                ("INC-MEM-1", 1, self.fingerprint, "resolved", float(row[2]) - 30, float(row[2]) + 30),
            )
            # Prior peer episode so eligible_fast_path threshold (≥2 verified) is met.
            prior_created = now - 200
            evidence0 = json.dumps(
                {
                    "runbook": "alloy_start",
                    "operation": "start",
                    "running": True,
                    "sample": [1, prior_created - 1],
                }
            )
            db.execute(
                """INSERT INTO resolver_outcomes
                   (incident,generation,fingerprint,outcome,attempts,operation,detail,created)
                   VALUES (?,?,?,?,?,?,?,?)""",
                ("INC-MEM-0", 1, self.fingerprint, "verified_repair", 1, "start", "seed", prior_created),
            )
            db.execute(
                """INSERT INTO resolver_memory
                   (id,incident,fingerprint,runbook,evidence,created)
                   VALUES (?,?,?,?,?,?)""",
                ("INC-MEM-0:1", "INC-MEM-0", self.fingerprint, "alloy_start", evidence0, prior_created),
            )
            db.execute(
                """INSERT INTO resolver_episodes
                   (incident,generation,fingerprint,outcome,started,ended)
                   VALUES (?,?,?,?,?,?)""",
                (
                    "INC-MEM-0",
                    1,
                    self.fingerprint,
                    "resolved",
                    prior_created - 20,
                    prior_created + 20,
                ),
            )

        perf = runbook_performance(str(self.db.resolve()), self.fingerprint)
        self.assertGreaterEqual(perf["verified"], 2)
        self.assertTrue(perf["eligible_fast_path"])

        knowledge = infrastructure_knowledge(str(self.db.resolve()), self.fingerprint, self.device)
        self.assertGreaterEqual(len(knowledge.get("verified_repairs") or []), 1)

        # Second occurrence of the same type reuses fingerprint memory and records again.
        with closing(sqlite3.connect(self.db)) as db, db:
            prior_memory = db.execute(
                "SELECT COUNT(*) FROM resolver_memory WHERE fingerprint=?",
                (self.fingerprint,),
            ).fetchone()[0]
        self.assertGreaterEqual(prior_memory, 2)

        self._seed_case("INC-MEM-2", 1, self.dispatch2, 22)
        self._finalize_verified("INC-MEM-2", 1, self.dispatch2, 22, "mem-exec:2")

        with closing(sqlite3.connect(self.db)) as db, db:
            mem_incidents = {
                r[0]
                for r in db.execute(
                    "SELECT incident FROM resolver_memory WHERE fingerprint=?",
                    (self.fingerprint,),
                ).fetchall()
            }
            second = db.execute(
                "SELECT outcome FROM resolver_outcomes WHERE incident=?",
                ("INC-MEM-2",),
            ).fetchone()
            diagnosing_memory = db.execute(
                "SELECT evidence FROM resolver_memory WHERE fingerprint=? ORDER BY created DESC LIMIT 3",
                (self.fingerprint,),
            ).fetchall()
        self.assertIn("INC-MEM-1", mem_incidents)
        self.assertIn("INC-MEM-2", mem_incidents)
        self.assertEqual(second[0], "verified_repair")
        self.assertGreaterEqual(len(diagnosing_memory), 2)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})


if __name__ == "__main__":
    unittest.main()
