"""V2.38 F1 Hybrid AI Engine — hermetic unit + integration coverage."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from resolver.hybrid_ai_engine import (
    budget_dashboard,
    classify_complexity,
    compress_context,
    detect_gpu_availability,
    ensure_hybrid_ai_schema,
    hybrid_ai_engine_snapshot,
    provider_health_snapshot,
    record_token_usage,
    reserve_cloud_budget,
    run_hybrid_ai,
    settle_cloud_reservation,
    select_backends,
    validate_structured_response,
)


ROOT = Path(__file__).resolve().parents[1]


class HybridAiEngineV238Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hybrid.db")
        ensure_hybrid_ai_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_cloud_only_works_without_gpu(self):
        selection = select_backends(
            mode="cloud_only",
            cloud_configured=True,
            local_configured=True,
            gpu_observation={"gpu_present": False},
        )
        self.assertEqual(selection.backends, ("cloud",))
        self.assertTrue(selection.cloud_only_without_gpu)
        self.assertIs(selection.gpu_available, False)

    def test_gpu_detection_unknown_when_missing(self):
        self.assertIsNone(detect_gpu_availability(None))
        self.assertTrue(detect_gpu_availability({"gpu_identity": "NVIDIA"}))
        self.assertFalse(detect_gpu_availability({"gpu_present": False}))

    def test_complexity_routing_prefers_cloud(self):
        selection = select_backends(
            mode="local_first",
            incident={"labels": {"alertname": "cascade multi-site outage", "severity": "critical"}},
            local_configured=True,
            cloud_configured=True,
            gpu_observation={"gpu_present": False},
        )
        self.assertEqual(selection.complexity, "critical")
        self.assertEqual(selection.backends[0], "cloud")

    def test_context_compression_and_validation(self):
        compressed = compress_context("word " * 5000, max_chars=200)
        self.assertIn("compressed", compressed)
        self.assertLessEqual(len(compressed), 240)
        bad = validate_structured_response("short")
        self.assertFalse(bad["valid"])
        good = validate_structured_response(
            "Diagnostika: observed evidence only; no mutation authorized here."
        )
        self.assertTrue(good["valid"])
        blocked = validate_structured_response(
            '```json\n{"observation":"x","confidence":0.9,"authorize_mutation":true}\n```',
            stage="analysis",
        )
        self.assertFalse(blocked["valid"])
        self.assertEqual(blocked["reason"], "artifact_must_not_authorize_mutation")

    def test_cache_budget_and_run(self):
        calls = {"n": 0}

        def cloud(prompt: str) -> str:
            calls["n"] += 1
            return "Diagnostika: enrolled probe evidence summarized without inventing zeros."

        first = run_hybrid_ai(
            prompt="Summarize WAN",
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            local_configured=False,
            database=self.db,
            session="s1",
        )
        self.assertTrue(first.ok)
        self.assertFalse(first.cache_hit)
        second = run_hybrid_ai(
            prompt="Summarize WAN",
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            local_configured=False,
            database=self.db,
            session="s1",
        )
        self.assertTrue(second.cache_hit)
        self.assertEqual(calls["n"], 1)
        budget = budget_dashboard(self.db, daily_limit=1.0, monthly_limit=10.0)
        self.assertGreaterEqual(budget.daily_spent, 0.0)
        self.assertFalse(budget.blocked)

    def test_cloud_reservation_settlement_is_idempotent_and_conflict_safe(self):
        reservation = reserve_cloud_budget(
            self.db,
            estimate_usd=0.01,
            session="settlement-retry",
            provider="openai",
            daily_limit=1.0,
            monthly_limit=10.0,
        )
        self.assertIsNotNone(reservation)
        measured_cost = settle_cloud_reservation(
            self.db,
            reservation,
            prompt_tokens=12,
            completion_tokens=4,
        )
        self.assertEqual(
            settle_cloud_reservation(
                self.db,
                reservation,
                prompt_tokens=12,
                completion_tokens=4,
            ),
            measured_cost,
        )
        with self.assertRaisesRegex(ValueError, "reservation_settlement_conflict"):
            settle_cloud_reservation(
                self.db,
                reservation,
                prompt_tokens=13,
                completion_tokens=4,
            )
        with closing(sqlite3.connect(self.db)) as db:
            row = db.execute(
                "SELECT prompt_tokens, completion_tokens, estimated_usd, status "
                "FROM hybrid_ai_token_usage WHERE id=?",
                (reservation,),
            ).fetchone()
        self.assertEqual(row, (12, 4, measured_cost, "ok"))

    def test_budget_blocks_when_exceeded(self):
        record_token_usage(
            self.db,
            session="s",
            backend="cloud",
            provider="openai",
            prompt_tokens=1_000_000,
            completion_tokens=1_000_000,
        )
        result = run_hybrid_ai(
            prompt="Anything",
            mode="cloud_only",
            cloud_call=lambda p: "Diagnostika: should not run under exceeded budget path.",
            cloud_configured=True,
            database=self.db,
            daily_budget=0.0001,
            monthly_budget=0.0001,
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "budget_exceeded")

    def test_invalid_budget_values_are_rejected_before_reservation(self):
        invalid_amounts = (float("nan"), float("inf"), float("-inf"), -1.0, True)
        for estimate in invalid_amounts:
            with self.subTest(estimate=estimate), self.assertRaisesRegex(ValueError, "invalid_estimate_usd"):
                reserve_cloud_budget(
                    self.db,
                    estimate_usd=estimate,
                    session="test",
                    provider="openai",
                    daily_limit=1.0,
                    monthly_limit=10.0,
                )
        for limit_name in ("daily_limit", "monthly_limit"):
            with self.subTest(limit=limit_name), self.assertRaisesRegex(ValueError, f"invalid_{limit_name}"):
                limits = {"daily_limit": 1.0, "monthly_limit": 10.0}
                limits[limit_name] = float("nan")
                reserve_cloud_budget(
                    self.db,
                    estimate_usd=0.01,
                    session="test",
                    provider="openai",
                    **limits,
                )
        with self.assertRaisesRegex(ValueError, "invalid_timestamp"):
            reserve_cloud_budget(
                self.db,
                estimate_usd=0.01,
                session="test",
                provider="openai",
                daily_limit=1.0,
                monthly_limit=10.0,
                now=float("nan"),
            )

    def test_unreadable_cost_ledger_blocks_cloud_dispatch(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE ai_cost (id TEXT PRIMARY KEY)")
        calls = []
        with self.assertRaises(sqlite3.OperationalError):
            run_hybrid_ai(
                prompt="Anything",
                mode="cloud_only",
                cloud_call=lambda prompt: calls.append(prompt),
                cloud_configured=True,
                local_configured=False,
                database=self.db,
            )
        self.assertEqual(calls, [])

    def test_offline_and_null_local(self):
        selection = select_backends(mode="offline", local_configured=True, cloud_configured=True)
        self.assertEqual(selection.backends, ())
        snap = hybrid_ai_engine_snapshot(mode="cloud_only", health_probes={"cloud": {"status": "healthy", "observed": 1}})
        self.assertEqual(snap["feature"], "F1")
        self.assertFalse(snap["safety"]["recommendations_authorize_mutation"])
        self.assertEqual(provider_health_snapshot(None)["backends"]["local"]["status"], "unknown")

    def test_classify_complexity_levels(self):
        self.assertEqual(classify_complexity({"labels": {"severity": "critical"}}), "critical")
        self.assertIn(classify_complexity({}, "hi"), ("trivial", "standard"))

    def test_schema_migration_idempotent(self):
        first = ensure_hybrid_ai_schema(self.db)
        second = ensure_hybrid_ai_schema(self.db)
        self.assertTrue(first["ok"])
        self.assertTrue(second["ok"])

    def test_cloud_only_env_profile_still_documented(self):
        text = (ROOT / "deploy" / "ai.cloud-only.env.example").read_text(encoding="utf-8")
        self.assertIn("INFRAOPS_AI_LOCAL_PROVIDER=null", text)


if __name__ == "__main__":
    unittest.main()
