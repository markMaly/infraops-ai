from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from resolver.application.use_cases.knowledge_versioning import (
    knowledge_snapshot,
    learning_policy,
    publish_knowledge_version,
)
from resolver.continuous_learning import feedback_audit


class KnowledgeVersioningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "kb.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_publish_verified_only_and_no_runbook_promotion(self):
        out = publish_knowledge_version(
            self.db,
            summary="WAN failover verified",
            entries=[
                {
                    "kind": "verified_success",
                    "verified": True,
                    "payload": {"incident": "inc-1", "strategy": "teltonika_failover"},
                },
                {
                    "kind": "ai_suggestion_unverified",
                    "verified": True,  # forced false
                    "payload": {"suggestion": "rewrite dns"},
                },
            ],
            now=1_700_000_000.0,
        )
        self.assertTrue(out["ok"])
        self.assertFalse(out["automatic_retraining"])
        self.assertEqual(out["executable_runbooks_promoted"], 0)
        snap = knowledge_snapshot(self.db)
        self.assertEqual(snap["latest"]["version_id"], out["version_id"])
        kinds = {e["kind"] for e in snap["entries"]}
        self.assertIn("verified_success", kinds)
        self.assertIn("ai_suggestion_unverified", kinds)
        for entry in snap["entries"]:
            self.assertEqual(entry["executable_runbook"], 0)
            if entry["kind"] == "ai_suggestion_unverified":
                self.assertEqual(entry["verified"], 0)

    def test_rejects_unverified_success_kind(self):
        with self.assertRaises(ValueError):
            publish_knowledge_version(
                self.db,
                summary="bad",
                entries=[{"kind": "verified_success", "verified": False, "payload": {}}],
            )

    def test_historical_versions_keep_shared_entry_ids(self):
        first = publish_knowledge_version(
            self.db,
            summary="v1",
            entries=[
                {
                    "entry_id": "same",
                    "kind": "verified_success",
                    "verified": True,
                    "payload": {"n": 1},
                }
            ],
            now=10.0,
        )
        second = publish_knowledge_version(
            self.db,
            summary="v2",
            entries=[
                {
                    "entry_id": "same",
                    "kind": "verified_success",
                    "verified": True,
                    "payload": {"n": 2},
                }
            ],
            parent_version=first["version_id"],
            now=20.0,
        )
        snap = knowledge_snapshot(self.db, version_id=first["version_id"])
        self.assertEqual(snap["entries"][0]["payload"]["n"], 1)
        snap2 = knowledge_snapshot(self.db, version_id=second["version_id"])
        self.assertEqual(snap2["entries"][0]["payload"]["n"], 2)

    def test_learning_policy_and_feedback_audit_flags(self):
        policy = learning_policy()
        self.assertFalse(policy["automatic_retraining"])
        self.assertFalse(policy["unverified_ai_suggestions_executable"])
        audit = feedback_audit(self.db, {})
        self.assertFalse(audit["automatic_retraining"])
        self.assertTrue(audit["versioned_knowledge_base"])
        self.assertFalse(audit["unverified_ai_suggestions_executable"])


if __name__ == "__main__":
    unittest.main()
