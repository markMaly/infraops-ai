"""Characterization of JARVIS 3.1 starting behavior before adaptive-recovery wiring.

These tests document the pre-change runtime contracts. Later adaptive-recovery
tests assert the new fail-closed behavior when the feature is enforced.
"""
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.learning_quality import failed_attempt_blocks, failed_attempt_record
from resolver.recovery_strategy import recovery_strategy, recovery_strategy_with_negatives


class Jarvis31CharacterizationTests(unittest.TestCase):
    def test_disabled_mode_keeps_the_plain_recovery_strategy(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_select_strategy

        calls = []

        def strategy(database, fingerprint, kind, device):
            calls.append(("plain", fingerprint, kind, device))
            return {"eligible_fast_path": False, "verified": 0}

        def negatives(*args):
            calls.append(("negatives",))
            return {"eligible_fast_path": True}

        selected = adaptive_runtime_select_strategy(
            "unused.db",
            {"fingerprint": "fp"},
            {"kind": "ubuntu", "device": "dns1"},
            strategy,
            mode_fn=lambda site: "DISABLED",
            identity_fn=lambda case, target: {"site": "malachov", "action_id": "start", "target_hash": "t", "enrollment_digest": "e"},
            negatives_fn=negatives,
        )
        self.assertEqual(selected["mode"], "DISABLED")
        self.assertFalse(selected["strategy"]["eligible_fast_path"])
        self.assertEqual(calls, [("plain", "fp", "ubuntu", "dns1")])

    def test_enforced_mode_uses_negative_memory_and_failed_lookup_blocks_fast_path(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_select_strategy

        def strategy(database, fingerprint, kind, device):
            return {"eligible_fast_path": True, "verified": 2}

        def negatives(database, fingerprint, kind, device, action, target_hash, enrollment):
            self.assertEqual((action, target_hash, enrollment), ("linux_service_start", "target", "enroll"))
            return {"eligible_fast_path": False, "failed_attempt_blocked": True}

        selected = adaptive_runtime_select_strategy(
            "unused.db",
            {"fingerprint": "fp"},
            {"kind": "ubuntu", "device": "dns1"},
            strategy,
            mode_fn=lambda site: "ENFORCED",
            identity_fn=lambda case, target: {
                "site": "malachov",
                "action_id": "linux_service_start",
                "target_hash": "target",
                "enrollment_digest": "enroll",
            },
            negatives_fn=negatives,
        )
        self.assertEqual(selected["mode"], "ENFORCED")
        self.assertTrue(selected["strategy"]["failed_attempt_blocked"])
        self.assertFalse(selected["strategy"]["eligible_fast_path"])

        def broken(*args):
            raise sqlite3.Error("negative memory unavailable")

        failed = adaptive_runtime_select_strategy(
            "unused.db",
            {"fingerprint": "fp"},
            {"kind": "ubuntu", "device": "dns1"},
            strategy,
            mode_fn=lambda site: "ENFORCED",
            identity_fn=lambda case, target: {
                "site": "malachov",
                "action_id": "linux_service_start",
                "target_hash": "target",
                "enrollment_digest": "enroll",
            },
            negatives_fn=broken,
        )
        self.assertFalse(failed["strategy"]["eligible_fast_path"])
        self.assertTrue(failed["strategy"]["failed_attempt_unknown"])

    def test_missing_failed_attempt_table_is_unblocked(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            db = str(Path(folder) / "empty.db")
            sqlite3.connect(db).close()
            digest = hashlib.sha256(b"target").hexdigest()
            self.assertFalse(failed_attempt_blocks(db, "fp", "service_start", digest, digest, 1000))

    def test_live_classified_runbook_does_not_enable_legacy_fast_path(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            db = Path(folder) / "db"
            now = 100000
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
                conn.execute("CREATE TABLE resolver_memory(id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
                for generation in (1, 2):
                    conn.execute(
                        "INSERT INTO resolver_outcomes VALUES ('inc',?,'fp','verified_repair',1,'op',?)",
                        (generation, now - 100 + generation),
                    )
                    proof = {
                        "runbook": "linux_service_start",
                        "device": "dns1",
                        "kind": "ubuntu",
                        "operation": "op",
                        "independent_health": True,
                        "sample_time": 99900,
                    }
                    conn.execute(
                        "INSERT INTO resolver_memory VALUES (?,'fp','linux_service_start',?)",
                        ("inc:" + str(generation), json.dumps(proof)),
                    )
            decision = recovery_strategy(str(db), "fp", "ubuntu", "dns1", now)
            self.assertFalse(decision["eligible_fast_path"])
            self.assertEqual(decision["verified"], 0)

    def test_with_negatives_fail_open_when_checker_errors(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            db = Path(folder) / "db"
            now = 100000
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,created REAL)")
                conn.execute("CREATE TABLE resolver_memory(id TEXT,fingerprint TEXT,runbook TEXT,evidence TEXT)")
                for generation in (1, 2):
                    conn.execute(
                        "INSERT INTO resolver_outcomes VALUES ('inc',?,'fp','verified_repair',1,'op',?)",
                        (generation, now - 100 + generation),
                    )
                    proof = {
                        "runbook": "service_start",
                        "device": "dns1",
                        "kind": "technitium",
                        "operation": "op",
                        "independent_health": True,
                    }
                    conn.execute(
                        "INSERT INTO resolver_memory VALUES (?,'fp','service_start',?)",
                        ("inc:" + str(generation), json.dumps(proof)),
                    )
            target = hashlib.sha256(b"dns1").hexdigest()
            enroll = hashlib.sha256(b"enroll").hexdigest()
            failed_attempt_record(str(db), "fp", "op", target, enroll, "escalated", now - 10)
            blocked = recovery_strategy_with_negatives(str(db), "fp", "technitium", "dns1", "op", target, enroll, now)
            self.assertTrue(blocked["failed_attempt_blocked"])
            self.assertFalse(blocked["eligible_fast_path"])

    def test_enforced_diagnosis_gate_blocks_dispatch_when_decision_holds(self):
        from resolver.application.use_cases.recovery_runtime_hooks import adaptive_runtime_diagnosis_gate

        gate = adaptive_runtime_diagnosis_gate(
            "unused.db",
            {"id": "inc", "generation": 1},
            {"kind": "ubuntu", "device": "dns1"},
            {"emergency_stop": False, "auto_mode": "full"},
            [],
            {"eligible_fast_path": True},
            {"allow_fast_path": True},
            "ENFORCED",
            apply_fn=lambda *args: {
                "mode": "ENFORCED",
                "block_dispatch": True,
                "allow_fast_path": False,
                "decision": {"decision": "INVESTIGATE_UPSTREAM"},
            },
            hold_fn=lambda *args: {"explanation_sk": "held"},
            fast_path_fn=lambda *args: True,
        )
        self.assertTrue(gate["blocked"])
        self.assertFalse(gate["allow_fast"])
        self.assertEqual(gate["hold"]["explanation_sk"], "held")


if __name__ == "__main__":
    unittest.main()
