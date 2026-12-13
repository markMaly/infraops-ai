"""Mandatory regression coverage for BUG-FR-001 … BUG-FR-009."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from resolver.application.use_cases.capacity_predictions import capacity_predictions_report
from resolver.application.use_cases.daily_briefing import (
    daily_infrastructure_briefing,
    overnight_window,
    resolve_timezone,
)
from resolver.application.use_cases.jarvis_ai_bridge import hybrid_advisory_execute
from resolver.application.use_cases.knowledge_versioning import (
    entries_for_version,
    ensure_knowledge_schema,
    publish_knowledge_version,
)
from resolver.application.use_cases.wan_policy_brief import resolve_wan_policy, wan_policy_brief
from resolver.domain.contracts.jarvis_api import separate_status_layers
from resolver.hybrid_ai_engine import (
    ensure_hybrid_ai_schema,
    run_hybrid_ai,
    sanitize_prompt,
)
from upgrades.migration_framework import (
    Migration,
    execute_migration_plan,
    validate_migration_source,
)


class BugFr001KnowledgeVersioning(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "kb.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_two_versions_retain_identical_entry_ids(self):
        entry = {
            "entry_id": "shared-1",
            "kind": "verified_success",
            "verified": True,
            "payload": {"incident": "inc-a", "note": "v1"},
        }
        v1 = publish_knowledge_version(self.db, summary="first", entries=[entry], now=1_700_000_000.0)
        entry2 = {
            "entry_id": "shared-1",
            "kind": "verified_success",
            "verified": True,
            "payload": {"incident": "inc-a", "note": "v2"},
        }
        v2 = publish_knowledge_version(
            self.db,
            summary="second",
            entries=[entry2],
            parent_version=v1["version_id"],
            now=1_700_000_100.0,
        )
        self.assertNotEqual(v1["version_id"], v2["version_id"])
        rows_v1 = entries_for_version(self.db, v1["version_id"])
        rows_v2 = entries_for_version(self.db, v2["version_id"])
        self.assertEqual(len(rows_v1), 1)
        self.assertEqual(len(rows_v2), 1)
        self.assertEqual(rows_v1[0]["entry_id"], "shared-1")
        self.assertEqual(rows_v2[0]["entry_id"], "shared-1")
        self.assertEqual(rows_v1[0]["payload"]["note"], "v1")
        self.assertEqual(rows_v2[0]["payload"]["note"], "v2")
        schema = ensure_knowledge_schema(self.db)
        self.assertEqual(schema["entry_primary_key"], ["entry_id", "version_id"])


class BugFr002StrictVerification(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "kb.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_rejects_string_integer_malformed_verified_flags(self):
        for bad in ("true", 1, 0, "yes", None, "", []):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    publish_knowledge_version(
                        self.db,
                        summary="bad-flag",
                        entries=[
                            {
                                "entry_id": "e1",
                                "kind": "verified_success",
                                "verified": bad,
                                "payload": {},
                            }
                        ],
                    )


class BugFr003SanitizedPromptPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hybrid.db")
        ensure_hybrid_ai_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_providers_receive_sanitized_prompt(self):
        seen = {}

        def cloud(prompt: str) -> str:
            seen["prompt"] = prompt
            return "Diagnostika: evidence-only advisory summary without mutation authority."

        secret_prompt = (
            "Diagnostika WAN with api_key=SUPERSECRETTOKEN123 and sk-abcdefghijklmnopqrstuv "
            "must stay redacted for providers."
        )
        result = run_hybrid_ai(
            prompt=secret_prompt,
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            database=self.db,
            use_cache=False,
        )
        self.assertTrue(result.ok)
        self.assertIn("prompt", seen)
        self.assertNotIn("SUPERSECRETTOKEN123", seen["prompt"])
        self.assertNotIn("sk-abcdefghijklmnopqrstuv", seen["prompt"])
        self.assertIn("<redacted", seen["prompt"])
        self.assertEqual(result.sanitized_prompt, seen["prompt"])

    def test_local_only_cannot_fall_back_to_cloud(self):
        cloud_calls = {"n": 0}

        def cloud(prompt: str) -> str:
            cloud_calls["n"] += 1
            return "Diagnostika: cloud must not run under local_only mode path."

        def local(prompt: str) -> str:
            return "Diagnostika: local-only evidence path; no cloud fallback allowed."

        outcome = hybrid_advisory_execute(
            prompt="Diagnostika: local path only with enough characters here.",
            stage="analysis",
            mode="local_only",
            incident={},
            database=self.db,
            local_call=local,
            cloud_call=cloud,
            local_configured=True,
            cloud_configured=True,
        )
        self.assertTrue(outcome.ok)
        self.assertEqual(cloud_calls["n"], 0)
        self.assertEqual(outcome.backend, "local")

    def test_sanitize_prompt_helper(self):
        cleaned = sanitize_prompt("password=hunter2 bearer token=abc")
        self.assertNotIn("hunter2", cleaned)
        self.assertIn("<redacted>", cleaned)


class BugFr003BudgetNoDoubleCount(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hybrid.db")
        ensure_hybrid_ai_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_external_cloud_ledger_not_double_billed(self):
        from resolver.hybrid_ai_engine import budget_dashboard, record_token_usage, run_hybrid_ai

        def cloud(prompt: str) -> str:
            return "Diagnostika: evidence-only advisory summary without mutation authority."

        result = run_hybrid_ai(
            prompt="Diagnostika: cloud path with external reserve_cost already charged.",
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            database=self.db,
            use_cache=False,
            cloud_usage_accounted_externally=True,
        )
        self.assertTrue(result.ok)
        # Hybrid table may have a row, but USD must stay 0 when externally accounted.
        import sqlite3

        db = sqlite3.connect(self.db)
        try:
            usd = db.execute("SELECT COALESCE(SUM(estimated_usd),0) FROM hybrid_ai_token_usage").fetchone()[0]
        finally:
            db.close()
        self.assertEqual(float(usd), 0.0)
        # Authoritative ai_cost spend still contributes to unified dashboard.
        db = sqlite3.connect(self.db)
        try:
            db.execute(
                "CREATE TABLE ai_cost (id TEXT PRIMARY KEY, ts REAL, session TEXT, kind TEXT, "
                "model TEXT, input INTEGER, cached INTEGER, output INTEGER, usd REAL, state TEXT)"
            )
            db.execute(
                "INSERT INTO ai_cost VALUES (?,?,?,?,?,?,?,?,?,?)",
                ("r1", 1_700_000_000.0, "s", "chat", "m", 1, 0, 1, 0.42, "measured"),
            )
            db.commit()
        finally:
            db.close()
        dash = budget_dashboard(self.db, daily_limit=10.0, monthly_limit=100.0, now=1_700_000_050.0)
        self.assertGreaterEqual(dash.daily_spent, 0.42)


class BugFr004TypedFailures(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "hybrid.db")
        ensure_hybrid_ai_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_provider_failures_are_observable(self):
        def cloud(prompt: str) -> str:
            raise RuntimeError("upstream_timeout")

        result = run_hybrid_ai(
            prompt="Diagnostika: force provider failure for diagnostics path.",
            mode="cloud_only",
            cloud_call=cloud,
            cloud_configured=True,
            database=self.db,
        )
        self.assertFalse(result.ok)
        self.assertTrue(result.provider_failures)
        self.assertEqual(result.provider_failures[0]["error_type"], "RuntimeError")
        db = sqlite3.connect(self.db)
        try:
            count = db.execute("SELECT COUNT(*) FROM hybrid_ai_provider_diagnostics").fetchone()[0]
        finally:
            db.close()
        self.assertGreaterEqual(count, 1)


class BugFr005CapacityMetadata(unittest.TestCase):
    def test_stale_capacity_never_reported_as_current(self):
        now = 1_700_000_000.0
        rows = [
            {
                "id": "disk-1",
                "kind": "disk_used_percent",
                "observed": now - 10_000,
                "forecast": {"status": "projected_threshold", "confidence": 0.9},
                "confidence": 0.9,
                "source": "capacity_forecasts",
            }
        ]

        def fake_snapshot(database, now=None):
            return rows

        from unittest import mock

        with mock.patch(
            "resolver.application.use_cases.capacity_predictions._load_capacity_snapshot",
            return_value=fake_snapshot,
        ):
            payload = capacity_predictions_report("db.sqlite", enabled=True, now=now)
        self.assertEqual(len(payload["forecasts"]), 1)
        item = payload["forecasts"][0]
        self.assertEqual(item["metric_type"], "disk_used_percent")
        self.assertEqual(item["observed_at"], now - 10_000)
        self.assertEqual(item["freshness"], "stale")
        self.assertEqual(item["forecast_status"], "stale")
        self.assertEqual(item["forecast"]["status"], "stale")
        self.assertEqual(item["confidence"], 0.9)
        self.assertEqual(item["source"], "capacity_forecasts")


class BugFr006StatusSeparation(unittest.TestCase):
    def test_missing_evidence_is_unknown_not_healthy(self):
        separated = separate_status_layers(
            api_success=True,
            evidence_present=False,
            health_value="ok",
        )
        self.assertTrue(separated["api_success"])
        self.assertEqual(separated["evidence_availability"], "missing")
        self.assertEqual(separated["infrastructure_health"], "unknown")


class BugFr007WanPolicyAuthority(unittest.TestCase):
    def test_wan_policy_reflects_enrollment_not_hardcode_only(self):
        enrollment = [
            {
                "id": "starlink_primary",
                "role": "primary",
                "wan_health_id": "starlink",
                "interface": "ether1",
                "marks": ["0x1"],
            },
            {
                "id": "teltonika_backup",
                "role": "backup",
                "wan_health_id": "teltonika",
                "interface": "ether2",
                "marks": ["0x2"],
            },
        ]
        policy = resolve_wan_policy(enrollment=enrollment)
        self.assertEqual(policy["preferred_wan"], "starlink_primary")
        self.assertEqual(policy["failover_wan"], "teltonika_backup")
        self.assertEqual(policy["policy_source"], "enrollment")
        brief = wan_policy_brief(
            enrollment=enrollment,
            multiwan_snapshot={
                "preferred": "starlink_primary",
                "active": "teltonika_backup",
                "paths": {
                    "starlink_primary": {"role": "primary", "wan_status": "path_unreachable"},
                    "teltonika_backup": {"role": "backup", "wan_status": "healthy", "active": True},
                },
            },
        )
        self.assertEqual(brief["active_wan"], "teltonika_backup")
        self.assertFalse(brief["overwrites_multiwan_v10"])


class BugFr008OvernightBriefingTz(unittest.TestCase):
    def test_europe_bratislava_window_and_dst(self):
        # 2026-03-29 10:00 Europe/Bratislava — after EU spring-forward.
        tz = resolve_timezone("Europe/Bratislava")
        local = datetime(2026, 3, 29, 10, 0, tzinfo=tz)
        window = overnight_window(now=local.timestamp(), tz_name="Europe/Bratislava")
        self.assertEqual(window["timezone"], "Europe/Bratislava")
        self.assertIn("2026-03-28T18:00:00", window["start_local"])
        self.assertIn("2026-03-29T08:00:00", window["end_local"])
        # DST transition: end should reflect +02:00 after spring forward.
        self.assertTrue(
            window["end_local"].endswith("+02:00") or window["dst_active_end"] is True
        )

        out = daily_infrastructure_briefing(
            incidents=[
                {
                    "id": "inc-night",
                    "state": "open",
                    "observed": local.timestamp() - 3600 * 12,
                    "event": {"labels": {"alertname": "WANLatencyHigh"}},
                }
            ],
            now=local.timestamp(),
            tz_name="Europe/Bratislava",
            repairs=[{"outcome": "verified_repair", "observed": local.timestamp() - 3600 * 10}],
        )
        self.assertEqual(out["timezone"], "Europe/Bratislava")
        self.assertIn("Window (Europe/Bratislava)", out["answer"])
        self.assertGreaterEqual(out["overnight_incident_count"], 1)


class BugFr009MigrationLedger(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_rejects_invalid_entry_points(self):
        bad = self.root / "upgrade-infraops-v999.py"
        bad.write_text("x = 1\n", encoding="utf-8")
        errors = validate_migration_source(bad)
        self.assertTrue(any("missing_entry_point" in e for e in errors))

    def test_interruption_rollback_and_restart(self):
        script = self.root / "upgrade-infraops-v238.py"
        script.write_text(
            "def main():\n    return 0\n\nif __name__ == '__main__':\n    raise SystemExit(main())\n",
            encoding="utf-8",
        )
        migration = Migration(version=238, path=script, label=script.name)
        db = str(self.root / "ledger.db")
        calls = {"n": 0}

        def fail_once(m: Migration) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("boom")

        first = execute_migration_plan([migration], database=db, runner=fail_once, now=1.0)
        self.assertFalse(first["ok"])
        self.assertEqual(first["failed"]["error_type"], "RuntimeError")

        def ok_runner(m: Migration) -> None:
            calls["n"] += 1

        second = execute_migration_plan([migration], database=db, runner=ok_runner, now=2.0, resume=True)
        self.assertTrue(second["ok"])
        self.assertEqual(len(second["executed"]), 1)

        third = execute_migration_plan([migration], database=db, runner=ok_runner, now=3.0, resume=True)
        self.assertTrue(third["ok"])
        self.assertEqual(len(third["skipped"]), 1)


if __name__ == "__main__":
    unittest.main()
