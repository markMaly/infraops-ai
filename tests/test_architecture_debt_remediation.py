"""Architecture debt remediation guards for PR #19 (FIX-22).

Prefer deleting duplicate authorities over new layers. Do not treat JI-01/12/14/15
façades as duplicates of UX-19 /homepage-incident-brief.
"""
from __future__ import annotations

import ast
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DeadDuplicateModuleBanTests(unittest.TestCase):
    """Unwired duplicate modules removed — single authorities remain."""

    FORBIDDEN_PATHS = (
        "resolver/infrastructure/persistence/recovery_schema.py",
        "resolver/application/workers/runtime_supervision.py",
    )

    def test_forbidden_duplicate_modules_absent(self):
        present = [p for p in self.FORBIDDEN_PATHS if (ROOT / p).is_file()]
        self.assertEqual(present, [])

    def test_recovery_schema_authority_is_orchestration(self):
        from resolver.recovery_orchestration import recovery_reservation_schema

        self.assertTrue(callable(recovery_reservation_schema))


class JiFacadesAreNotUx19DuplicatesTests(unittest.TestCase):
    """JI single façades must remain distinct from UX-19 homepage incident brief.

    JI-02…13 extensions are *panels* on existing façades (+ ``/wan-policy-brief``),
    not parallel modules — do not delete them as duplicate authorities.
    """

    REQUIRED = (
        "resolver/application/use_cases/unified_infrastructure_context.py",
        "resolver/application/use_cases/hybrid_ai_optimization.py",
        "resolver/application/use_cases/daily_briefing.py",
        "resolver/application/use_cases/cascade_protection.py",
        "resolver/application/use_cases/wan_policy_brief.py",
        "resolver/application/use_cases/grafana_incident_center.py",
    )

    def test_ji_and_ux19_façades_present(self):
        missing = [p for p in self.REQUIRED if not (ROOT / p).is_file()]
        self.assertEqual(missing, [])

    def test_homepage_daily_brief_distinct_from_incident_brief(self):
        from resolver.application.use_cases.daily_briefing import homepage_daily_brief
        from resolver.application.use_cases.grafana_incident_center import (
            homepage_incident_brief,
        )

        self.assertTrue(callable(homepage_daily_brief))
        self.assertTrue(callable(homepage_incident_brief))
        self.assertIsNot(homepage_daily_brief, homepage_incident_brief)

    def test_ji_extensions_are_panels_not_parallel_modules(self):
        """JI-02…13 attach via panel helpers; wan-policy-brief is the JI-06 surface."""
        from resolver.application.use_cases import daily_briefing as briefing
        from resolver.application.use_cases import unified_infrastructure_context as uic
        from resolver.application.use_cases.wan_policy_brief import wan_policy_brief

        self.assertTrue(callable(uic._attach_intelligence_panels))
        self.assertTrue(callable(briefing._extend_briefing_panels))
        self.assertTrue(callable(wan_policy_brief))
        # No parallel JI-02…13 module files under use_cases/
        banned = (
            "ji_02_memory.py",
            "ji_memory.py",
            "ji_drift.py",
            "ji_anomaly.py",
            "ji_rca.py",
            "parallel_intelligence.py",
        )
        use_cases = ROOT / "resolver" / "application" / "use_cases"
        present = [n for n in banned if (use_cases / n).is_file()]
        self.assertEqual(present, [])


class GrafanaReconcileBusyTimeoutTests(unittest.TestCase):
    """BUG-FR-017: Grafana sync paths must set busy_timeout (no lock-storm default)."""

    def test_connect_sets_busy_timeout(self):
        from resolver.grafana_alert_reconciliation import _connect

        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "agent.sqlite")
            with _connect(path) as db:
                row = db.execute("PRAGMA busy_timeout").fetchone()
            self.assertIsNotNone(row)
            self.assertGreaterEqual(int(row[0]), 30000)


class FlattenLocalCallCopiesDocumentedTests(unittest.TestCase):
    """Identical local ``_call`` helpers are intentional for v238 flatten (no package import)."""

    def test_four_façades_keep_local_call_for_flatten(self):
        façades = (
            "resolver/application/use_cases/unified_infrastructure_context.py",
            "resolver/application/use_cases/hybrid_ai_optimization.py",
            "resolver/application/use_cases/cascade_protection.py",
            "resolver/application/use_cases/grafana_incident_center.py",
        )
        for rel in façades:
            tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
            names = {
                n.name
                for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            self.assertIn("_call", names, msg=rel)


if __name__ == "__main__":
    unittest.main()
