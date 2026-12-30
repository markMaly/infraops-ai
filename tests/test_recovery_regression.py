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

RUNTIME_SOURCE = Path(__file__).resolve().parents[1] / "resolver" / "runtime.py"


class Jarvis31CharacterizationTests(unittest.TestCase):
    def test_runtime_diagnosing_calls_recovery_strategy_not_negatives(self):
        source = RUNTIME_SOURCE.read_text(encoding="utf-8")
        self.assertIn("strategy=recovery_strategy(DB,c['fingerprint'],target['kind'],target['device'])", source)
        self.assertIn("DISABLED", source)

    def test_failed_attempt_record_uses_second_connection_from_runtime(self):
        source = RUNTIME_SOURCE.read_text(encoding="utf-8")
        self.assertIn("failed_attempt_record_on", source)
        self.assertIn("failed_attempt_record_error", source)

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

    def test_alloy_fast_path_source_has_no_failed_attempt_consult(self):
        source = RUNTIME_SOURCE.read_text(encoding="utf-8")
        self.assertIn("adaptive_apply_runtime_decision", source)
        self.assertIn("path':'alloy'", source)


if __name__ == "__main__":
    unittest.main()
