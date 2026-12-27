"""Generated runtime flattening must preserve standard-library module bindings.

V2.38 embeds a briefing module that imports ``datetime`` as a class. In shared
agent globals, rebinding the module breaks ``cost_overview()`` and ``/budget``.
The generator rewrites self-shadowing imports instead of relying on host aliases.
"""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import sqlite3
import sys
import tempfile
import types
import unittest
from contextlib import closing
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def _load_upgrade(version: str):
    path = ROOT / "upgrades" / f"upgrade-infraops-v{version}.py"
    spec = importlib.util.spec_from_file_location(f"upgrade_v{version}_aud_r3_03", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


def _chain_v238() -> str:
    tests_dir = str(ROOT / "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import test_v237_production_artifact_acceptance as artifact

    agent, _executor = artifact._chain_v237_artifacts()
    mod = _load_upgrade("238")
    agent = mod.patch_agent(agent)
    if '"version":"2.38"' not in agent and '"version": "2.38"' not in agent:
        raise AssertionError("generated agent is not V2.38")
    return agent


class FlattenNamespaceCollisionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v238 = _load_upgrade("238")
        cls.agent = _chain_v238()

    def test_flatten_rewrites_datetime_self_shadow_import(self):
        sample = (
            "from __future__ import annotations\n"
            "from datetime import datetime, timedelta, timezone, tzinfo\n"
            "from resolver.application.use_cases.control_plane_brief import control_plane_brief\n"
            "def build(ts):\n"
            "    return datetime.fromtimestamp(ts, tz=timezone.utc) + timedelta(hours=1)\n"
            "def ann(x: datetime | None) -> tzinfo | None:\n"
            "    return None\n"
        )
        flat = self.v238.flatten_module(sample)
        self.assertNotIn("from datetime import datetime", flat)
        self.assertIn("import datetime", flat)
        self.assertIn("from datetime import timedelta, timezone, tzinfo", flat)
        self.assertIn("datetime.datetime", flat)
        self.assertNotIn("from resolver.", flat)
        # Shared globals: prior ``import datetime`` (module) must survive the embed.
        ns: dict = {}
        exec("import datetime\nmodule_before=datetime\n", ns)
        exec(compile(flat, "flatten-datetime", "exec"), ns)
        self.assertIs(ns["datetime"], ns["module_before"])
        self.assertTrue(hasattr(ns["datetime"], "datetime"))
        built = ns["build"](0.0)
        self.assertEqual(built.tzinfo, ns["timezone"].utc)

    def test_flatten_leaves_non_shadowing_imports_intact(self):
        sample = "import datetime\nfrom datetime import timedelta\nX=timedelta(seconds=1)\n"
        flat = self.v238.flatten_module(sample)
        self.assertIn("import datetime", flat)
        self.assertIn("from datetime import timedelta", flat)
        self.assertNotIn("datetime.datetime", flat)

    def test_rewrite_preserves_original_fstring_quotes(self):
        sample = (
            "from datetime import datetime, timedelta\n"
            "def build(question, window):\n"
            "    lines = [f'Briefing: {question}', f\"Window ({window['timezone']})\"]\n"
            "    return datetime.fromtimestamp(0) + timedelta(hours=1), lines\n"
        )
        flat = self.v238.flatten_module(sample)
        self.assertIn("import datetime\n", flat)
        self.assertIn("from datetime import timedelta\n", flat)
        self.assertIn("f'Briefing: {question}'", flat)
        self.assertIn('f"Window ({window[\'timezone\']})"', flat)
        self.assertIn("datetime.datetime.fromtimestamp", flat)
        compile(flat, "flatten-fstring", "exec")

    def test_rewrite_function_has_no_unparse_call(self):
        src = Path(self.v238.__file__).read_text(encoding="utf-8")
        start = src.index("def _rewrite_stdlib_self_shadow_imports")
        end = src.index("\ndef flatten_module")
        body = src[start:end]
        self.assertIn("AUD-R5-01", body)
        self.assertIsNone(re.search(r"(?<!`)ast\.unparse\s*\(", body))

    def test_hermetic_micro_documented(self):
        from scripts.release_agent_artifact import HERMETIC_CPYTHON_MICRO

        self.assertEqual(HERMETIC_CPYTHON_MICRO, "3.12.3")
        wf = (ROOT / ".github" / "workflows" / "staging-acceptance.yml").read_text(encoding="utf-8")
        self.assertGreaterEqual(wf.count('python-version: "3.12.3"'), 2)
        m610 = (ROOT / ".github" / "workflows" / "m610-security.yml").read_text(encoding="utf-8")
        self.assertIn("python-version: '3.12.3'", m610)

    def test_double_flatten_identical(self):
        raw = (ROOT / "resolver" / "application" / "use_cases" / "daily_briefing.py").read_text(encoding="utf-8")
        a = self.v238.flatten_module(raw)
        b = self.v238.flatten_module(raw)
        self.assertEqual(a, b)
        self.assertEqual(hashlib.sha256(a.encode()).hexdigest(), hashlib.sha256(b.encode()).hexdigest())
        self.assertNotIn("from datetime import datetime", a)
        tree = ast.parse(a)
        self.assertNotIn("datetime", self.v238._self_shadowing_stdlib_imports(tree))

    def test_generated_agent_has_no_datetime_class_shadow(self):
        self.assertNotIn("from datetime import datetime", self.agent)
        # daily_briefing must still be present and use qualified class access.
        self.assertIn("def overnight_window", self.agent)
        self.assertIn("datetime.datetime", self.agent)
        tree = ast.parse(self.agent)
        shadowed = self.v238._self_shadowing_stdlib_imports(tree)
        self.assertNotIn("datetime", shadowed)

    def test_cost_overview_survives_daily_briefing_embed(self):
        """Host datetime.module binding must survive the daily_briefing flatten embed."""
        # Extract: budget helpers (host) + flattened daily_briefing region before Handler.
        marker = "class Handler("
        self.assertIn(marker, self.agent)
        budget_start = self.agent.index("import math, datetime, calendar, hashlib")
        # cost_overview ends before heal_record in baseline; keep through days= return.
        cost_def = self.agent.index("def cost_overview():", budget_start)
        # Embeds sit between last pre-Handler symbols and Handler.
        handler_at = self.agent.index(marker)
        # daily_briefing symbols must appear before Handler after flatten rewrite.
        brief_at = self.agent.index("def overnight_window", budget_start)
        self.assertLess(cost_def, brief_at)
        self.assertLess(brief_at, handler_at)

        with tempfile.TemporaryDirectory(prefix="aud-r3-03-") as tmp:
            db = Path(tmp) / "history.db"
            # Minimal host prelude + cost_overview body + rewritten briefing import region.
            # Pull LOCAL_TZ/BUDGET_DEFAULT/schema + cost helpers from agent text.
            end_cost = self.agent.index("\ndef heal_record(", cost_def)
            host = self.agent[budget_start:end_cost]
            # Flattened briefing block: from first rewritten datetime import near overnight_window.
            # Walk backward from overnight_window to the ``import datetime`` rewrite line.
            region = self.agent[max(0, brief_at - 4000) : handler_at]
            # Keep from the module docstring / import datetime of daily_briefing rewrite.
            import_at = region.rfind("\nimport datetime\n")
            if import_at < 0:
                import_at = region.find("import datetime\n")
            self.assertGreaterEqual(import_at, 0, "rewritten import datetime missing near briefing")
            briefing = region[import_at:]
            # Stop briefing before unrelated following embeds that need heavy deps.
            stop_markers = (
                "\ndef migrate_v238_intelligent_infrastructure",
                "\ndef unified_infrastructure_context",
                "\ndef hybrid_ai_optimization",
                "\ndef cascade_protection",
            )
            cut = len(briefing)
            for sm in stop_markers:
                idx = briefing.find(sm)
                if 0 <= idx < cut:
                    cut = idx
            # Also stop at next top-level def that isn't briefing-related after overnight/build.
            briefing = briefing[:cut]

            import calendar
            import datetime as datetime_mod
            import json
            import math
            import sqlite3
            import time
            from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

            ns: dict = {
                "__name__": "aud_r3_03_ns",
                "DB": str(db),
                "MODEL": "gpt-4.1-mini",
                "sqlite3": sqlite3,
                "json": json,
                "math": math,
                "calendar": calendar,
                "time": time,
                "datetime": datetime_mod,
                "ZoneInfo": ZoneInfo,
                "ZoneInfoNotFoundError": ZoneInfoNotFoundError,
                "Any": object,
            }
            exec(compile(host + "\n" + briefing + "\n", "aud_r3_03_slice", "exec"), ns)
            ns["db"].close()
            self.assertTrue(hasattr(ns["datetime"], "datetime"))
            # cost_overview also reads the baseline ``usage`` table (created earlier in app.py).
            with closing(sqlite3.connect(str(db))) as conn, conn:
                conn.execute("create table if not exists usage (ts real)")
            overview = ns["cost_overview"]()
            self.assertIsInstance(overview, dict)
            self.assertIn("settings", overview)
            self.assertIn("daily", overview)
            self.assertIn("monthly", overview)
            self.assertIn("overnight_window", ns)
            window = ns["overnight_window"](now=1_700_000_000.0)
            self.assertIn("start_local", window)


class ZapBudgetFunctionalHarnessTests(unittest.TestCase):
    def test_harness_requires_functional_budget(self):
        text = (ROOT / "scripts" / "zap_authenticated_dast.py").read_text(encoding="utf-8")
        self.assertIn("admin_get_budget_functional", text)
        self.assertIn("admin_bearer_budget_functional", text)
        self.assertIn("admin-budget-authenticated", text)
        self.assertNotIn("residual datetime shadowing bug", text)
        # Functional success required — not the prior authz-only/500 waiver.
        self.assertIn("not authz-pass/500", text)


if __name__ == "__main__":
    unittest.main()
