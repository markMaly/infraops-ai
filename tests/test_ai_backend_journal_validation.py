import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class AiBackendJournalValidationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db_path = Path(tmp.name) / "agent.sqlite"
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "CREATE TABLE resolver_journal(incident TEXT,ts REAL,phase TEXT,data TEXT)"
            )
        self.env = {
            "sqlite3": sqlite3,
            "json": json,
            "time": __import__("time"),
            "DB": str(self.db_path),
        }
        source = (ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
        # Load only the journal helpers without executing the full runtime module body.
        start = source.index("def resolver_ai_backend_journal_payload")
        end = source.index("\n# Explicit case transitions.")
        exec(compile(source[start:end], "runtime.py", "exec"), self.env)

    def test_valid_payload_persists(self):
        with sqlite3.connect(self.db_path) as db:
            self.env["resolver_log"](
                db,
                "case-1",
                "ai_backend",
                {"backend": "local", "stage": "diagnosis", "outcome": "success"},
            )
            row = db.execute("SELECT phase,data FROM resolver_journal").fetchone()
        self.assertEqual(row[0], "ai_backend")
        self.assertEqual(json.loads(row[1])["backend"], "local")

    def test_invalid_payloads_are_rejected(self):
        invalid = [
            "not-a-dict",
            {"backend": "local"},
            {"backend": "remote", "stage": "diagnosis", "outcome": "success"},
            {"backend": "local", "stage": "", "outcome": "success"},
            {"backend": "local", "stage": "diagnosis", "outcome": 1},
            {"backend": "local", "stage": "diagnosis", "outcome": "success", "extra": True},
            {"backend": "local", "stage": "diagnosis", "outcome": "success", "latency_ms": -1},
        ]
        with sqlite3.connect(self.db_path) as db:
            for payload in invalid:
                with self.subTest(payload=payload):
                    with self.assertRaises(ValueError):
                        self.env["resolver_log"](db, "case-1", "ai_backend", payload)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM resolver_journal").fetchone()[0], 0)

    def test_non_ai_phases_unchanged(self):
        with sqlite3.connect(self.db_path) as db:
            self.env["resolver_log"](db, "case-1", "note", {"any": "shape"})
            self.assertEqual(
                json.loads(db.execute("SELECT data FROM resolver_journal").fetchone()[0])["any"],
                "shape",
            )


if __name__ == "__main__":
    unittest.main()
