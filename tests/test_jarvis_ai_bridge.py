from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resolver.application.use_cases.jarvis_ai_bridge import (
    grounded_assistant_answer,
    hybrid_advisory_execute,
    hybrid_advisory_report,
    hybrid_runtime_policy,
)
from resolver.hybrid_ai_engine import ensure_hybrid_ai_schema


class JarvisAiBridgeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "bridge.db")
        ensure_hybrid_ai_schema(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_hybrid_advisory_returns_report(self):
        report = hybrid_advisory_report(
            prompt="Diagnostika: WAN latency evidence only; no mutation authorized here.",
            stage="analysis",
            mode="cloud_only",
            incident={"labels": {"alertname": "WANLatencyHigh", "severity": "critical"}},
            database=self.db,
            local_call=None,
            cloud_call=lambda _prompt: (
                "Diagnostika: observed WAN latency on enrolled probe; "
                "no mutation authorized here."
            ),
            local_configured=False,
            cloud_configured=True,
        )
        self.assertIsInstance(report, str)
        self.assertIn("WAN", report)

    def test_hybrid_advisory_forwards_sanitized_prompt(self):
        seen = {}

        def cloud(prompt: str) -> str:
            seen["prompt"] = prompt
            return (
                "Diagnostika: observed WAN latency on enrolled probe; "
                "no mutation authorized here."
            )

        outcome = hybrid_advisory_execute(
            prompt="Diagnostika: api_key=SHOULD_NOT_LEAK_TO_PROVIDER for WAN review.",
            stage="analysis",
            mode="cloud_only",
            incident={"labels": {"alertname": "WANLatencyHigh"}},
            database=self.db,
            local_call=None,
            cloud_call=cloud,
            local_configured=False,
            cloud_configured=True,
        )
        self.assertTrue(outcome.ok)
        self.assertIn("prompt", seen)
        self.assertNotIn("SHOULD_NOT_LEAK_TO_PROVIDER", seen["prompt"])
        self.assertEqual(outcome.sanitized_prompt, seen["prompt"])

    def test_hybrid_advisory_falls_back_when_engine_missing(self):
        with mock.patch(
            "resolver.application.use_cases.jarvis_ai_bridge._load_run_hybrid_ai",
            return_value=None,
        ):
            self.assertIsNone(
                hybrid_advisory_report(
                    prompt="x",
                    stage="analysis",
                    mode="hybrid",
                    incident={},
                    database=None,
                    local_call=lambda _prompt: "ok",
                    cloud_call=None,
                    local_configured=True,
                    cloud_configured=False,
                )
            )

    def test_grounded_assistant_answer(self):
        answer = grounded_assistant_answer(
            "What happened overnight?",
            inventory={"status": "unavailable"},
            incidents=[],
            telemetry=None,
        )
        self.assertIsNotNone(answer)
        self.assertTrue(answer["ok"])
        self.assertEqual(answer["authority"], "none")
        self.assertIn("Confirmed:", answer["answer"])
        self.assertFalse(answer["invented_data"])

    def test_hybrid_runtime_policy_invariants(self):
        policy = hybrid_runtime_policy()
        self.assertTrue(policy["ok"])
        self.assertFalse(policy["package_import_in_runtime"])
        self.assertFalse(policy["execution_bypass"])
        self.assertFalse(policy["recommendations_authorize_mutation"])
        self.assertTrue(policy["cloud_only_without_gpu_supported"])
        self.assertFalse(policy["legacy_transport_fallback"])
        self.assertFalse(policy["typeerror_zero_arg_retry"])
        self.assertTrue(policy["typed_prompt_providers_required"])
        self.assertTrue(policy["provider_recommend_stubs_remain"])
        self.assertTrue(policy["sanitized_prompt_forwarded"])
        self.assertTrue(policy["local_only_blocks_cloud"])
        self.assertTrue(policy["typed_provider_failures"])
        self.assertTrue(policy["runtime_prefers_hybrid_advisory_execute"])
        self.assertIn("budget_exceeded", policy["legacy_fallback_blocked_on"])
        self.assertEqual(policy["authority"], "none")

    def test_zero_arg_provider_rejected_without_retry(self):
        outcome = hybrid_advisory_execute(
            prompt="Diagnostika: WAN latency evidence only; no mutation authorized here.",
            stage="analysis",
            mode="cloud_only",
            incident={"labels": {"alertname": "WANLatencyHigh"}},
            database=self.db,
            local_call=None,
            cloud_call=lambda: "should-not-run",  # type: ignore[arg-type,return-value]
            local_configured=False,
            cloud_configured=True,
        )
        self.assertFalse(outcome.ok)
        failures = " ".join(
            f"{f.get('error_type','')}:{f.get('reason','')}" for f in outcome.provider_failures
        )
        self.assertTrue(
            "provider_call_rejects_sanitized_prompt" in failures
            or outcome.error_type in ("TypeError", "HybridEngineRejected")
            or (outcome.reason or "").find("provider") >= 0
            or outcome.provider_failures
        )


if __name__ == "__main__":
    unittest.main()
