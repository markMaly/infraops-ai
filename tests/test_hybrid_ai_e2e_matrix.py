"""Hermetic Hybrid AI E2E matrix — exactly 22 release-candidate cases."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]

# mode, stage, supported, known, local_ok, cloud_ok, expected_backends
HYBRID_AI_E2E_MATRIX = [
    ("local_first", "analysis", True, True, True, True, ["local", "cloud"]),
    ("local_first", "analysis", True, True, True, False, ["local"]),
    ("local_first", "analysis", True, True, False, True, ["cloud"]),
    ("local_only", "analysis", True, True, True, True, ["local"]),
    ("local_only", "analysis", True, True, False, True, []),
    ("cloud_first", "analysis", True, True, True, True, ["cloud", "local"]),
    ("cloud_first", "analysis", True, True, True, False, ["local"]),
    ("cloud_first", "analysis", True, True, False, True, ["cloud"]),
    ("cloud_only", "analysis", True, True, True, True, ["cloud"]),
    ("cloud_only", "analysis", True, True, True, False, []),
    ("cloud_only", "verification", False, False, False, True, ["cloud"]),
    ("hybrid", "analysis", False, False, True, True, ["cloud", "local"]),
    ("hybrid", "analysis", True, True, True, True, ["local", "cloud"]),
    ("hybrid", "verification", False, False, True, True, ["local", "cloud"]),
    ("hybrid", "resolution", False, False, False, True, ["cloud"]),
    ("offline", "analysis", True, True, True, True, []),
    ("offline", "verification", False, False, False, False, []),
    ("local_only", "resolution", False, False, True, False, ["local"]),
    ("cloud_only", "resolution", True, False, False, True, ["cloud"]),
    ("local_first", "verification", False, False, False, False, []),
    ("hybrid", "analysis", False, False, False, False, []),
    ("cloud_first", "verification", True, True, False, False, []),
]


class HybridAiE2EMatrixTests(unittest.TestCase):
    def test_matrix_has_exactly_twenty_two_cases(self):
        self.assertEqual(len(HYBRID_AI_E2E_MATRIX), 22)
        modes = {row[0] for row in HYBRID_AI_E2E_MATRIX}
        for required in (
            "local_first",
            "local_only",
            "cloud_first",
            "cloud_only",
            "hybrid",
            "offline",
        ):
            self.assertIn(required, modes)

    def test_adaptive_route_twenty_two_cases(self):
        from resolver.adaptive_routing import adaptive_route

        for mode, stage, supported, known, local_ok, cloud_ok, expected in HYBRID_AI_E2E_MATRIX:
            with self.subTest(
                mode=mode, stage=stage, local_ok=local_ok, cloud_ok=cloud_ok, expected=expected
            ):
                decision = adaptive_route(mode, stage, supported, known, local_ok, cloud_ok)
                self.assertEqual(decision["backends"], expected)

    def test_null_provider_removes_transport_from_route(self):
        from resolver.architecture.ai_providers import provider_allows_transport
        from resolver.adaptive_routing import adaptive_route

        self.assertFalse(provider_allows_transport("deterministic"))
        decision = adaptive_route("hybrid", "analysis", False, False, False, True)
        self.assertEqual(decision["backends"], ["cloud"])

    def test_production_config_ai_block_passes_preflight(self):
        from scripts.production_preflight import check_production_config

        result = check_production_config(ROOT / "deploy" / "production.config.example.json")
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result.get("ai_configured"))
        cfg = json.loads(
            (ROOT / "deploy" / "production.config.example.json").read_text(encoding="utf-8")
        )
        self.assertEqual(cfg["ai"]["advisory_deadline_seconds"], 1800)
        self.assertIn("cloud_only", cfg["ai"]["modes"])
        self.assertIn("offline", cfg["ai"]["modes"])
        self.assertEqual(cfg["ai"]["cloud_only_install"]["mode"], "cloud_only")

    def test_cloud_only_install_env_example_present(self):
        text = (ROOT / "deploy" / "ai.cloud-only.env.example").read_text(encoding="utf-8")
        self.assertIn("INFRAOPS_AI_LOCAL_PROVIDER=null", text)
        self.assertIn("INFRAOPS_AI_CLOUD_PROVIDER=openai", text)
        self.assertIn("INFRAOPS_AI_ADVISORY_DEADLINE_SECONDS=1800", text)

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

    def test_offline_mode_requires_null_providers(self):
        from resolver.architecture.ai_providers import validate_ai_config_block

        errors = validate_ai_config_block(
            {
                "mode": "offline",
                "local_provider": "ollama",
                "cloud_provider": "openai",
                "recommendations_authorize_mutation": False,
            }
        )
        self.assertIn("offline_mode_requires_null_providers", errors)
        self.assertEqual(
            validate_ai_config_block(
                {
                    "mode": "offline",
                    "local_provider": "null",
                    "cloud_provider": "deterministic",
                    "advisory_deadline_seconds": 1800,
                    "recommendations_authorize_mutation": False,
                }
            ),
            [],
        )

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

    def test_grafana_and_prometheus_observability(self):
        dash = json.loads(
            (ROOT / "monitoring" / "grafana" / "hybrid-ai.json").read_text(encoding="utf-8")
        )
        exprs = [
            target.get("expr", "")
            for panel in dash["panels"]
            for target in panel.get("targets") or []
        ]
        blob = "\n".join(exprs)
        self.assertIn("infraops_ai_backend_up", blob)
        self.assertIn("infraops_ai_backend_latency_ms", blob)
        rules = (ROOT / "monitoring" / "prometheus" / "hybrid-ai.rules.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("InfraOpsAiBackendDown", rules)
        self.assertIn("infraops_ai_backend_latency_ms", rules)

    def test_resolver_ai_skips_null_local_and_honors_circuit(self):
        """Null local + open cloud circuit → unavailable (exec fixture)."""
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

    def test_offline_and_cloud_only_runtime_modes(self):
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
        case = {
            "id": "alert-2",
            "fingerprint": "fp-2",
            "event": json.dumps({"labels": {"alertname": "Other"}}),
        }
        settings = dict(env["RESOLVER_DEFAULTS"])
        settings["analysis_model"] = "gpt-4.1-mini"
        settings["local_model"] = ""
        env["resolver_settings"] = lambda: dict(settings)
        settings["ai_mode"] = "offline"
        with self.assertRaises(RuntimeError):
            env["resolver_ai"](case, "analysis", "Evidence indicates incomplete diagnosis.", "session")
        settings["ai_mode"] = "cloud_only"
        with mock.patch.dict(
            os.environ,
            {
                "INFRAOPS_AI_LOCAL_PROVIDER": "null",
                "INFRAOPS_AI_CLOUD_PROVIDER": "openai",
                "INFRAOPS_LOCAL_AI_URL": "http://127.0.0.1:9/v1",
                "INFRAOPS_LOCAL_AI_MODEL": "ignored",
            },
            clear=False,
        ), mock.patch("urllib.request.build_opener") as opener:
            # Force cloud circuit open so we only assert cloud_only never selects local.
            env["RESOLVER_BACKEND_FAILURES"] = {("cloud", "gpt-4.1-mini"): 10**12}
            with self.assertRaises(RuntimeError) as ctx:
                env["resolver_ai"](case, "analysis", "Evidence indicates incomplete diagnosis.", "session")
            self.assertIn("unavailable", str(ctx.exception).lower())
            opener.assert_not_called()

    def test_training_export_surface_still_present(self):
        from resolver import training_privacy

        self.assertTrue(callable(training_privacy.training_private_row))
        self.assertTrue(callable(training_privacy.training_export_manifest))

    def test_ui_exposes_all_six_modes(self):
        html = (ROOT / "ui" / "index.html").read_text(encoding="utf-8")
        for mode in (
            "local_first",
            "local_only",
            "cloud_first",
            "cloud_only",
            "hybrid",
            "offline",
        ):
            self.assertIn(f"'{mode}'", html)


if __name__ == "__main__":
    unittest.main()
