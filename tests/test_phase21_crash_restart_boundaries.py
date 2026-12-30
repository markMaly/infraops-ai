"""Phase XXI: crash/restart acceptance at claim / mutation / verify / terminal boundaries."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import resolver.execution_admission as admission
import resolver.software_recovery_ledger as ledger
from resolver.software_rollback_contracts import SystemdStartTransport, TypedMutationResult
from resolver import software_rollback_contracts as contracts
from tests.helpers.claim_environment import hermetic_claim_env, install_hermetic_claim_env


class Phase21CrashRestartBoundaryTests(unittest.TestCase):
    def setUp(self):
        # Survive ambient INFRAOPS_DEPLOYMENT pollution from earlier discover modules.
        install_hermetic_claim_env(self)
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p21-crash-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.db = self.base / "agent.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.dispatch = "c" * 64
        with sqlite3.connect(self.db) as db:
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
                ("INC-CRASH", 1, "dispatching", "firing", 1, None, None, "fp-crash"),
            )
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                ("service:app1", "INC-CRASH", 1, self.dispatch, "claimed"),
            )
            db.execute(
                """INSERT INTO recovery_reservation_history
                   (target,incident,generation,dispatch,state,observed)
                   VALUES (?,?,?,?,?,?)""",
                ("service:app1", "INC-CRASH", 1, self.dispatch, "claimed", time.time()),
            )
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?)",
                (3, self.dispatch, "service:app1", "test", "single_target", "active", "INC-CRASH", 1),
            )
        admission.ensure_execution_schema(self.db)
        self.ledger = str((self.base / "ledger.sqlite").resolve())

    def _claim(self):
        with hermetic_claim_env(), patch.object(
            admission, "unified_executor_stop_active", return_value=False
        ), patch.object(admission, "trusted_agent_database", return_value=True):
            return admission.claim_execution(
                self.db,
                dispatch=self.dispatch,
                incident="INC-CRASH",
                generation=1,
                target="service:app1",
                fence_token=3,
                operation="start",
                before_state={"ActiveState": "failed"},
                executor_id="crash-exec:1",
            )

    def test_crash_after_claim_executing_quarantines(self):
        claim = self._claim()
        self.assertEqual(claim.get("status"), "claimed", claim)
        out = admission.reconcile_orphaned_claims(
            self.db, startup_instance_id="restart-claim", active_executor_ids=()
        )
        self.assertEqual(out.get("status"), "ok", out)
        self.assertIn(self.dispatch, out.get("quarantined") or [])
        with sqlite3.connect(self.db) as db:
            state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            reservation = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
        self.assertEqual(state, "quarantined")
        self.assertEqual(reservation, "quarantined")

    def test_crash_after_verifying_quarantines_reservation(self):
        claim = self._claim()
        self.assertEqual(claim.get("status"), "claimed", claim)
        with patch.object(admission, "unified_executor_stop_active", return_value=False), patch.object(
            admission, "trusted_agent_database", return_value=True
        ):
            verifying = admission.mark_execution_verifying(
                self.db,
                dispatch=self.dispatch,
                executor_id="crash-exec:1",
                fence_token=3,
                detail={"mutation": {"outcome": "confirmed_applied"}},
            )
        self.assertEqual(verifying.get("status"), "ok", verifying)
        out = admission.reconcile_orphaned_claims(
            self.db, startup_instance_id="restart-verify", active_executor_ids=()
        )
        self.assertIn(self.dispatch, out.get("quarantined") or [])
        with sqlite3.connect(self.db) as db:
            claim_state = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            reservation = db.execute(
                "SELECT state FROM recovery_reservations WHERE dispatch=?",
                (self.dispatch,),
            ).fetchone()[0]
            fence = db.execute("SELECT state FROM platform_fences WHERE token=3").fetchone()[0]
        self.assertEqual(claim_state, "quarantined")
        self.assertEqual(reservation, "quarantined")
        self.assertEqual(fence, "active")

    def test_software_ledger_mutation_and_terminal_boundaries(self):
        fence = self.base / "fence.sqlite"
        fence.touch()
        os.chmod(fence, 0o600)
        with sqlite3.connect(fence) as db:
            db.execute(
                """CREATE TABLE platform_fences (
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                    state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT)"""
            )
            db.execute(
                "CREATE TABLE recovery_reservations (target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT)"
            )
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    1,
                    self.dispatch,
                    "systemd:infraops-agent.service",
                    "exec",
                    "single_target",
                    "active",
                    "INC-CRASH",
                    1,
                    "start",
                    "v1",
                ),
            )
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                ("systemd:infraops-agent.service", "INC-CRASH", 1, self.dispatch, "claimed"),
            )
        state = {"ActiveState": "failed", "InvocationID": "pre", "Id": "infraops-agent.service"}

        def start(_dispatch):
            state["ActiveState"] = "active"
            state["InvocationID"] = "post"
            return TypedMutationResult("confirmed_applied", observed=dict(state))

        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=lambda _d: TypedMutationResult("confirmed_applied"),
        )
        # Crash simulation: mark executing then stop before terminal finalize.
        contracts._ensure_ledger(self.ledger, str(fence.resolve()))
        contracts._mark(
            self.ledger,
            dispatch=self.dispatch,
            target=transport.resource_id(),
            operation="start",
            contract_sha256="d" * 64,
            fence_token=1,
            phase="reserved",
            before_state=dict(state),
            incident="INC-CRASH",
            generation=1,
            fence_database=str(fence.resolve()),
        )
        contracts._mark(
            self.ledger,
            dispatch=self.dispatch,
            target=transport.resource_id(),
            operation="start",
            contract_sha256="d" * 64,
            fence_token=1,
            phase="executing",
            before_state=dict(state),
            incident="INC-CRASH",
            generation=1,
            fence_database=str(fence.resolve()),
        )
        mid = ledger.reconcile_incomplete(self.ledger, self.dispatch, fence_database=str(fence.resolve()))
        self.assertEqual(mid.get("action"), "quarantine_uncertain_mutation")
        self.assertFalse(mid.get("replay_safe"))

        contracts._mark(
            self.ledger,
            dispatch=self.dispatch,
            target=transport.resource_id(),
            operation="start",
            contract_sha256="d" * 64,
            fence_token=1,
            phase="applied",
            before_state={"ActiveState": "failed"},
            after_state=dict(state),
            incident="INC-CRASH",
            generation=1,
            fence_database=str(fence.resolve()),
        )
        applied = ledger.reconcile_incomplete(self.ledger, self.dispatch, fence_database=str(fence.resolve()))
        self.assertEqual(applied.get("action"), "require_independent_verification")

        contracts._mark(
            self.ledger,
            dispatch=self.dispatch,
            target=transport.resource_id(),
            operation="start",
            contract_sha256="d" * 64,
            fence_token=1,
            phase="verified",
            before_state={"ActiveState": "failed"},
            after_state=dict(state),
            evidence={"source": "local_reader", "observed": time.time(), "observed_state": dict(state)},
            incident="INC-CRASH",
            generation=1,
            fence_database=str(fence.resolve()),
        )
        terminal = ledger.reconcile_incomplete(self.ledger, self.dispatch, fence_database=str(fence.resolve()))
        self.assertEqual(terminal.get("status"), "terminal")
        self.assertEqual(terminal.get("action"), "none")

    def test_terminal_failure_and_partial_rollback_are_not_replay_safe(self):
        # Exercise the actual persisted lifecycle, not a mock classifier.
        fence = self.base / "replay-fence.sqlite"
        fence.touch()
        os.chmod(fence, 0o600)
        contracts._ensure_ledger(self.ledger, str(fence.resolve()))
        sequences = [
            ("reserved", "blocked"),
            ("reserved", "executing", "failed"),
            ("reserved", "executing", "confirmed_no_op"),
            ("reserved", "executing", "replay_blocked"),
            ("reserved", "executing", "applied", "verified", "rollback_executing", "rolled_back"),
        ]
        for index, phases in enumerate(sequences):
            dispatch = format(index + 1, "064x")
            for phase in phases:
                ledger.persist_marker(
                    self.ledger, dispatch=dispatch, target="systemd:infraops-agent.service",
                    operation="rollback" if phase in ("rollback_executing", "rolled_back") else "start",
                    contract_sha256="d" * 64, fence_token=1,
                    phase=phase, before_state={"ActiveState": "failed"},
                    incident="INC-CRASH", generation=1, fence_database=str(fence.resolve()),
                )
            result = ledger.reconcile_incomplete(
                self.ledger, dispatch, fence_database=str(fence.resolve())
            )
            self.assertFalse(result["replay_safe"], result)
            if phases[-1] == "rolled_back":
                self.assertEqual(result["action"], "require_independent_rollback_verification")



if __name__ == "__main__":
    unittest.main()
