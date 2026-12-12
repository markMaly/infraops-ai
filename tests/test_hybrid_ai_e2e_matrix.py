"""Hermetic E2E matrix: providers × modes × circuit × budget/WoL gates."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


class HybridAiE2EMatrixTests(unittest.TestCase):
    def test_adaptive_route_matrix_for_all_modes(self):
        from resolver.adaptive_routing import adaptive_route

        cases = [
            ("local_first", "analysis", True, True, True, True, ["local", "cloud"]),
            ("local_only", "analysis", True, True, True, True, ["local"]),
            ("cloud_first", "analysis", True, True, True, True, ["cloud", "local"]),
            ("hybrid", "analysis", False, False, True, True, ["cloud", "local"]),
            ("hybrid", "analysis", True, True, True, True, ["local", "cloud"]),
            ("local_only", "analysis", True, True, False, True, []),
            ("cloud_first", "analysis", True, True, True, False, ["local"]),
        ]
        for mode, stage, supported, known, local_ok, cloud_ok, expected in cases:
            with self.subTest(mode=mode, stage=stage, local_ok=local_ok, cloud_ok=cloud_ok):
                decision = adaptive_route(mode, stage, supported, known, local_ok, cloud_ok)
                self.assertEqual(decision["backends"], expected)

    def test_null_provider_removes_transport_from_route(self):
        from resolver.architecture.ai_providers import provider_allows_transport
        from resolver.adaptive_routing import adaptive_route

        # Deterministic/null local with cloud openai → only cloud in hybrid unclassified.
        local_ok = False  # null has no transport
        cloud_ok = True
        self.assertFalse(provider_allows_transport("deterministic"))
        decision = adaptive_route("hybrid", "analysis", False, False, local_ok, cloud_ok)
        self.assertEqual(decision["backends"], ["cloud"])

    def test_production_config_ai_block_passes_preflight(self):
        from scripts.production_preflight import check_production_config

        result = check_production_config(ROOT / "deploy" / "production.config.example.json")
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result.get("ai_configured"))

    def test_invalid_ai_block_fails_preflight(self):
        from scripts.production_preflight import check_production_config

        cfg = json.loads(
            (ROOT / "deploy" / "production.config.example.json").read_text(encoding="utf-8")
        )
        cfg["ai"]["local_provider"] = "not-a-provider"
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as handle:
            json.dump(cfg, handle)
            path = Path(handle.name)
        try:
            result = check_production_config(path)
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["code"], "ai_config_invalid")
        finally:
            path.unlink(missing_ok=True)

    def test_agent_env_documents_hybrid_ai_keys(self):
        text = (ROOT / "deploy" / "agent.env.example").read_text(encoding="utf-8")
        for key in (
            "INFRAOPS_AI_LOCAL_PROVIDER",
            "INFRAOPS_LOCAL_AI_URL",
            "INFRAOPS_AI_POWER_ENABLED",
            "INFRAOPS_AI_ADVISORY_DEADLINE_SECONDS",
            "INFRAOPS_AI_BACKEND_HEALTH_ENABLED",
        ):
            self.assertIn(key, text)

    def test_grafana_hybrid_dashboard_targets_ai_metrics(self):
        dash = json.loads(
            (ROOT / "monitoring" / "grafana" / "hybrid-ai.json").read_text(encoding="utf-8")
        )
        exprs = []
        for panel in dash["panels"]:
            for target in panel.get("targets") or []:
                exprs.append(target.get("expr", ""))
        blob = "\n".join(exprs)
        self.assertIn("infraops_ai_backend_up", blob)
        self.assertIn("infraops_ai_backend_latency_ms", blob)

    def test_resolver_ai_skips_null_local_and_honors_circuit(self):
        """Exercise routing admission with null local + open cloud circuit via runtime exec fixture."""
        import sqlite3
        import test_upgrade_v232 as legacy
        from resolver.adaptive_routing import adaptive_route, adaptive_report_valid
        from resolver.cloud_prompt_privacy import cloud_diagnostic_prompt
        from resolver.runbook_learning import runbook_performance

        fixture = legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        env = fixture.env
        source = (legacy.ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8")
        exec(compile(source, str(legacy.ROOT / "resolver" / "runtime.py"), "exec"), env)
        for fn in legacy._RESERVATION_GLOBALS:
            env[fn.__name__] = fn
        env.update(
            cloud_diagnostic_prompt=cloud_diagnostic_prompt,
            adaptive_route=adaptive_route,
            adaptive_report_valid=adaptive_report_valid,
            runbook_performance=runbook_performance,
            KEY="fake-key",
            reserve_cost=mock.Mock(return_value="reservation"),
            settle_cost=mock.Mock(),
            sqlite3=sqlite3,
        )
        settings = dict(env["RESOLVER_DEFAULTS"])
        settings["ai_mode"] = "hybrid"
        settings["analysis_model"] = "gpt-4.1-mini"
        settings["local_model"] = ""
        env["resolver_settings"] = lambda: dict(settings)
        env["RESOLVER_BACKEND_FAILURES"] = {("cloud", "gpt-4.1-mini"): 10**12}
        case = {
            "id": "alert-1",
            "fingerprint": "fp-1",
            "event": json.dumps({"labels": {"alertname": "Other", "infraops_action": "none"}}),
        }
        with mock.patch.dict(
            os.environ,
            {
                "INFRAOPS_AI_LOCAL_PROVIDER": "null",
                "INFRAOPS_AI_CLOUD_PROVIDER": "openai",
                "INFRAOPS_LOCAL_AI_URL": "",
                "INFRAOPS_LOCAL_AI_MODEL": "",
            },
            clear=False,
        ):
            with self.assertRaises(RuntimeError) as ctx:
                env["resolver_ai"](case, "analysis", "Evidence indicates incomplete diagnosis.", "session")
            self.assertIn("unavailable", str(ctx.exception).lower())

    def test_training_export_surface_still_present(self):
        from resolver import training_privacy

        self.assertTrue(callable(training_privacy.training_private_row))
        self.assertTrue(callable(training_privacy.training_export_manifest))


if __name__ == "__main__":
    unittest.main()
