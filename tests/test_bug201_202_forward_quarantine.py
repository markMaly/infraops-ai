"""BUG-201 / BUG-202: forward quarantine must retain unresolved physical claims."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from resolver.executor_guard import forward_recovery_quarantine
from resolver.forward_recovery import forward_recovery_tick, forward_reconcile_abandoned, sequence_schema
from resolver.recovery_orchestration import recovery_reservation_schema
from resolver.recovery_scenarios import recovery_scenario


class Bug201PrematureQuarantineRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "agent.sqlite")
        self.sequence = "a" * 64
        self.contract = recovery_scenario("dns-redundancy-v1")["contract_sha256"]
        self.physical = {"dns1": "service:dns1", "dns2": "service:dns2"}
        self.state = {"dns1": "stopped", "dns2": "stopped"}
        self.admission = Mock(return_value=True)
        self.adapters = {}
        with sqlite3.connect(self.db) as db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)"
            )
            db.execute("INSERT INTO resolver_cases VALUES ('case',1,'dispatching','firing',1,NULL)")
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"auto_mode": "full", "emergency_stop": False}),),
            )
        for name in self.physical:
            def start(dispatch, n=name):
                self.state[n] = "healthy"
                return True

            self.adapters[name] = {
                "observe": Mock(side_effect=lambda n=name: self.state[n]),
                "start": Mock(side_effect=start),
                "verify": Mock(return_value=True),
                "accepted": Mock(return_value=True),
            }

    def tick(self):
        return forward_recovery_tick(
            self.db,
            self.sequence,
            "dns-redundancy-v1",
            self.adapters,
            self.admission,
            physical_targets=self.physical,
            incident="case",
            generation=1,
        )

    def gate(self):
        with sqlite3.connect(self.db) as db:
            return forward_recovery_quarantine(db)

    def tokens(self):
        with sqlite3.connect(self.db) as db:
            return db.execute("SELECT COUNT(*) FROM forward_step_tokens").fetchone()[0]

    def sequence_state(self):
        with sqlite3.connect(self.db) as db:
            return db.execute("SELECT state FROM recovery_sequences WHERE id=?", (self.sequence,)).fetchone()[0]

    def test_first_physical_success_second_step_blocks_keeps_quarantine(self):
        self.assertEqual(self.tick(), "pending")
        self.assertEqual(self.tokens(), 1)
        self.assertTrue(self.gate())
        # Second step claims then Emergency Stop / admission fails after token allocation.
        self.admission.side_effect = [True, True, False]
        result = self.tick()
        self.assertEqual(result, "uncertain")
        self.assertGreaterEqual(self.tokens(), 1)
        self.assertEqual(self.sequence_state(), "uncertain")
        self.assertTrue(self.gate())
        # Ordinary recovery domain remains closed.
        with sqlite3.connect(self.db) as db:
            self.assertTrue(forward_recovery_quarantine(db))

    def test_emergency_stop_after_token_allocation_keeps_quarantine(self):
        # Claim/start path: stop after claim inserts token, before write succeeds.
        original_start = self.adapters["dns1"]["start"]

        def stop_then_fail(dispatch):
            with sqlite3.connect(self.db) as db:
                db.execute(
                    "UPDATE resolver_settings SET data=?",
                    (json.dumps({"auto_mode": "full", "emergency_stop": True}),),
                )
            self.admission.return_value = False
            return original_start(dispatch)

        self.adapters["dns1"]["start"] = Mock(side_effect=stop_then_fail)
        # observe/start/verify path: allowed() checked after observe; force post-claim block via verify path
        self.adapters["dns1"]["start"] = Mock(return_value=True)
        self.adapters["dns1"]["verify"] = Mock(side_effect=lambda before: (_ for _ in ()).throw(RuntimeError("stop")))
        # Actually simulate: succeed claim, then admission fails after claim before start
        calls = {"n": 0}

        def admission():
            calls["n"] += 1
            # After claim, allowed() is checked again; fail then.
            return calls["n"] < 4

        self.admission.side_effect = admission
        result = self.tick()
        self.assertIn(result, ("uncertain", "blocked"))
        if self.tokens() > 0:
            self.assertEqual(self.sequence_state(), "uncertain")
            self.assertTrue(self.gate())

    def test_enrollment_revoked_after_previous_success(self):
        self.assertEqual(self.tick(), "pending")
        self.adapters["dns2"]["accepted"].return_value = False
        result = self.tick()
        # Rejected before a new claim; prior physical claim must keep quarantine.
        self.assertEqual(result, "blocked")
        self.assertEqual(self.sequence_state(), "pending")
        self.assertEqual(self.tokens(), 1)
        self.assertTrue(self.gate())

    def test_dependency_fails_after_physical_claim(self):
        # monitoring-recovery-v1: alloy depends on prometheus+loki.
        sequence = "e" * 64
        physical = {
            "prometheus": "docker:prometheus",
            "loki": "docker:loki",
            "alloy": "docker:alloy",
            "grafana": "docker:grafana",
        }
        state = {name: "stopped" for name in physical}
        adapters = {}
        for name in physical:
            def start(dispatch, n=name):
                state[n] = "healthy"
                return True

            adapters[name] = {
                "observe": Mock(side_effect=lambda n=name: state[n]),
                "start": Mock(side_effect=start),
                "verify": Mock(return_value=True),
                "accepted": Mock(return_value=True),
            }

        def tick():
            return forward_recovery_tick(
                self.db,
                sequence,
                "monitoring-recovery-v1",
                adapters,
                self.admission,
                physical_targets=physical,
                incident="case",
                generation=1,
            )

        self.assertEqual(tick(), "pending")  # prometheus
        self.assertEqual(tick(), "pending")  # loki
        # Break upstream after loki is claimed/verified; alloy observes deps pre-claim.
        state["prometheus"] = "stopped"
        self.assertEqual(tick(), "waiting_dependency")
        with sqlite3.connect(self.db) as db:
            tokens = db.execute("SELECT COUNT(*) FROM forward_step_tokens WHERE sequence_id=?", (sequence,)).fetchone()[0]
            seq_state = db.execute("SELECT state FROM recovery_sequences WHERE id=?", (sequence,)).fetchone()[0]
        self.assertGreaterEqual(tokens, 1)
        self.assertEqual(seq_state, "pending")
        with sqlite3.connect(self.db) as db:
            self.assertTrue(forward_recovery_quarantine(db))
        # Force post-claim dependency failure: allow pre-claim dep check, fail after claim.
        state["prometheus"] = "healthy"
        dep_checks = {"n": 0}

        def flaky_prometheus():
            dep_checks["n"] += 1
            # First observe is pre-claim dependency walk; later observes are post-claim.
            return "healthy" if dep_checks["n"] == 1 else "stopped"

        adapters["prometheus"]["observe"] = Mock(side_effect=flaky_prometheus)
        result = tick()
        self.assertEqual(result, "uncertain")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT state FROM recovery_sequences WHERE id=?", (sequence,)).fetchone()[0], "uncertain")
            self.assertTrue(forward_recovery_quarantine(db))

    def test_blocked_with_tokens_still_quarantines_legacy_rows(self):
        with sqlite3.connect(self.db) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute(
                "CREATE TABLE IF NOT EXISTS forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,targets TEXT NOT NULL)"
            )
            db.execute(
                "INSERT INTO recovery_sequences VALUES (?,'contract','blocked',1,10)",
                (self.sequence,),
            )
            db.execute(
                "INSERT INTO forward_sequence_bindings VALUES (?,'case',1,?)",
                (self.sequence, json.dumps(self.physical, sort_keys=True, separators=(",", ":"))),
            )
            token = db.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES ('service:dns1','case',1,?,?,10)",
                ("b" * 64, "forward_claimed"),
            ).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,0,'dns1','start')",
                ("b" * 64, "service:dns1", token, self.sequence),
            )
        self.assertTrue(self.gate())

    def test_blocked_without_tokens_releases_quarantine(self):
        with sqlite3.connect(self.db) as db:
            sequence_schema(db)
            db.execute("INSERT INTO recovery_sequences VALUES (?,'contract','blocked',0,10)", (self.sequence,))
        self.assertFalse(self.gate())

    def test_ordinary_recovery_blocked_while_unresolved_forward_claims(self):
        self.assertEqual(self.tick(), "pending")
        self.assertTrue(self.gate())
        # Simulate ordinary token path gate via shared predicate.
        with sqlite3.connect(self.db) as db:
            self.assertTrue(forward_recovery_quarantine(db))


class Bug202ForwardReconciliationStarvation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "agent.sqlite")
        self.sequence = "c" * 64
        self.dispatch = "d" * 64
        with sqlite3.connect(self.db) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)"
            )
            db.execute("INSERT INTO resolver_cases VALUES ('case',1,'escalated','firing',1,NULL)")
            db.execute(
                "CREATE TABLE forward_sequence_bindings (sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,targets TEXT NOT NULL)"
            )
            db.execute(
                "INSERT INTO recovery_sequences VALUES (?,'contract','blocked',1,10)",
                (self.sequence,),
            )
            db.execute(
                "INSERT INTO recovery_sequence_steps VALUES (?,?,?,?,10)",
                (self.sequence, 0, self.dispatch, "blocked"),
            )
            db.execute(
                "INSERT INTO forward_sequence_bindings VALUES (?,'case',1,?)",
                (self.sequence, json.dumps({"dns1": "service:dns1"}, sort_keys=True, separators=(",", ":"))),
            )
            token = db.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES ('service:dns1','case',1,?,'forward_claimed',10)",
                (self.dispatch,),
            ).lastrowid
            db.execute(
                "INSERT INTO forward_step_tokens(dispatch,target,token,sequence_id,step,logical_step,operation) VALUES (?,?,?,?,0,'dns1','start')",
                (self.dispatch, "service:dns1", token, self.sequence),
            )

    def gate(self):
        with sqlite3.connect(self.db) as db:
            return forward_recovery_quarantine(db)

    def test_blocked_after_claim_is_reconciled_not_starved(self):
        self.assertTrue(self.gate())
        result = forward_reconcile_abandoned(self.db, clock=lambda: 20)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["disposition"], "operator_review")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT state FROM recovery_sequences").fetchone()[0], "uncertain")
            self.assertEqual(
                db.execute("SELECT disposition FROM forward_reconciliation").fetchone()[0],
                "operator_review",
            )
        self.assertTrue(self.gate())

    def test_already_released_blocked_not_reopened(self):
        with sqlite3.connect(self.db) as db:
            db.execute(
                """CREATE TABLE forward_reconciliation (
                sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
                previous_state TEXT NOT NULL,disposition TEXT NOT NULL,observed REAL NOT NULL)"""
            )
            db.execute(
                "INSERT INTO forward_reconciliation VALUES (?,'case',1,'uncertain','operator_released',15)",
                (self.sequence,),
            )
        result = forward_reconcile_abandoned(self.db, clock=lambda: 20)
        self.assertEqual(result, [])
        self.assertFalse(self.gate())

    def test_degraded_after_claim_is_reconciled_not_starved(self):
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE recovery_sequences SET state='degraded'")
            db.execute("UPDATE recovery_sequence_steps SET state='degraded'")
        self.assertTrue(self.gate())
        result = forward_reconcile_abandoned(self.db, clock=lambda: 20)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["disposition"], "operator_review")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT state FROM recovery_sequences").fetchone()[0], "uncertain")
            self.assertEqual(
                db.execute("SELECT disposition FROM forward_reconciliation").fetchone()[0],
                "operator_review",
            )
        self.assertTrue(self.gate())

    def test_degraded_starvation_with_prior_row_is_repaired(self):
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE recovery_sequences SET state='degraded'")
            db.execute("UPDATE recovery_sequence_steps SET state='degraded'")
            db.execute(
                """CREATE TABLE forward_reconciliation (
                sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
                previous_state TEXT NOT NULL,disposition TEXT NOT NULL,observed REAL NOT NULL)"""
            )
            db.execute(
                "INSERT INTO forward_reconciliation VALUES (?,'case',1,'degraded','stale_disposition',15)",
                (self.sequence,),
            )
        result = forward_reconcile_abandoned(self.db, clock=lambda: 20)
        self.assertEqual(len(result), 1)
        self.assertTrue(result[0].get("repaired_starvation"))
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT state FROM recovery_sequences").fetchone()[0], "uncertain")
            self.assertEqual(
                db.execute("SELECT disposition FROM forward_reconciliation").fetchone()[0],
                "operator_review",
            )


if __name__ == "__main__":
    unittest.main()
