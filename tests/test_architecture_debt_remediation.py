"""Architecture debt remediation guards for PR #19 (FIX-22).

Prefer deleting duplicate authorities over new layers. Do not treat JI-01/12/14/15
façades as duplicates of UX-19 /homepage-incident-brief.
"""
from __future__ import annotations

import ast
import tempfile
import unittest
from contextlib import closing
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
        from resolver.grafana_alert_reconciliation import _grafana_sync_connect

        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "agent.sqlite")
            with closing(_grafana_sync_connect(path)) as db:
                row = db.execute("PRAGMA busy_timeout").fetchone()
            self.assertIsNotNone(row)
            self.assertGreaterEqual(int(row[0]), 30000)

    def test_connections_close_for_package_and_generated_reconciliation(self):
        import sqlite3
        from unittest.mock import patch
        from resolver import grafana_alert_reconciliation as module
        from scripts.release_agent_artifact import generate_release_agent_v238

        tree = ast.parse(generate_release_agent_v238()['agent'])
        namespace = dict(vars(module))
        for name in ('record_sync_health', 'load_sync_health', 'local_firing_fingerprints', 'reconcile_grafana_alerts'):
            node = [item for item in tree.body if isinstance(item, ast.FunctionDef) and item.name == name][-1]
            exec(compile(ast.Module(body=[node], type_ignores=[]), '<generated-grafana>', 'exec'), namespace)
        original_connect = sqlite3.connect
        for name, functions in (('package', vars(module)), ('generated', namespace)):
            with self.subTest(runtime=name), tempfile.TemporaryDirectory() as tmp:
                connections = []
                def tracked_connect(*args, **kwargs):
                    db = original_connect(*args, **kwargs)
                    connections.append(db)
                    return db
                with patch.object(module.sqlite3, 'connect', side_effect=tracked_connect):
                    path = str(Path(tmp) / 'agent.sqlite')
                    functions['record_sync_health'](path, status='ok', detail={}, now=1)
                    self.assertEqual(functions['load_sync_health'](path)['status'], 'ok')
                    self.assertEqual(functions['local_firing_fingerprints'](path), set())
                    result = functions['reconcile_grafana_alerts'](database=path, fetch_runtime=lambda: {'alerts':[]}, now=2, write_batches=False)
                    self.assertEqual(result['status'], 'synced')
                self.assertTrue(connections)
                for db in connections:
                    with self.assertRaises(sqlite3.ProgrammingError):
                        db.execute('SELECT 1')

    def test_failed_busy_timeout_setup_closes_connection(self):
        import sqlite3
        from unittest.mock import Mock, patch
        from resolver import grafana_alert_reconciliation as module

        db = Mock()
        db.execute.side_effect = sqlite3.OperationalError('busy timeout failed')
        with patch.object(module.sqlite3, 'connect', return_value=db):
            with self.assertRaisesRegex(sqlite3.OperationalError, 'busy timeout failed'):
                module._grafana_sync_connect('unused')
        db.close.assert_called_once_with()

    def test_failed_health_write_rolls_back_and_closes_connections(self):
        import sqlite3
        from unittest.mock import patch
        from resolver import grafana_alert_reconciliation as module

        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / 'agent.sqlite')
            module.record_sync_health(path, status='previous', detail={}, now=1)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TRIGGER reject_health BEFORE INSERT ON grafana_sync_health BEGIN SELECT RAISE(ABORT, 'rejected'); END")
            original_connect = sqlite3.connect
            connections = []
            def tracked_connect(*args, **kwargs):
                db = original_connect(*args, **kwargs)
                connections.append(db)
                return db
            with patch.object(module.sqlite3, 'connect', side_effect=tracked_connect):
                with self.assertRaisesRegex(sqlite3.IntegrityError, 'rejected'):
                    module.record_sync_health(path, status='new', detail={}, now=2)
            for db in connections:
                with self.assertRaises(sqlite3.ProgrammingError):
                    db.execute('SELECT 1')
            self.assertEqual(module.load_sync_health(path)['status'], 'previous')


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


class SingleAuthorityAcceptanceTests(unittest.TestCase):
    """Architecture-debt acceptance: one budget ledger, one correlator API, UI shell out of scope."""

    def test_hybrid_schema_single_budget_authority(self):
        import tempfile

        from resolver.hybrid_ai_engine import ensure_hybrid_ai_schema

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "hybrid.sqlite")
            out = ensure_hybrid_ai_schema(db)
        self.assertTrue(out.get("ok"))
        self.assertEqual(out.get("budget_authority"), "hybrid_ai_token_usage")
        self.assertIs(out.get("dual_budget_fork"), False)
        self.assertEqual(
            out.get("tables"),
            ["hybrid_ai_cache", "hybrid_ai_provider_diagnostics", "hybrid_ai_token_usage"],
        )

    def test_no_second_token_usage_table_ddl_in_resolver(self):
        """Only hybrid_ai_engine owns hybrid_ai_token_usage DDL."""
        offenders: list[str] = []
        for path in (ROOT / "resolver").rglob("*.py"):
            if path.name == "hybrid_ai_engine.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "CREATE TABLE" in text and "hybrid_ai_token_usage" in text:
                offenders.append(str(path.relative_to(ROOT)))
        self.assertEqual(offenders, [])

    def test_ui_shell_paths_not_owned_by_architecture_debt_suite(self):
        """PIC owns ui/ — this suite must not rewrite shell contracts."""
        self.assertTrue((ROOT / "ui" / "modules" / "ux-overhaul.js").is_file())
        # Debt suite stays backend-facing; UI contract failures route to PIC UX-FIX.
        self.assertTrue((ROOT / "tests" / "test_architecture_debt_remediation.py").is_file())


class ArchitectureDebtMetricsSnapshotTests(unittest.TestCase):
    """AUD-R6-08: measure actual remaining debt. Split is deferred (not Crit/High)."""

    def test_runtime_monolith_still_present(self):
        loc = len((ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8").splitlines())
        self.assertGreaterEqual(loc, 3000, "runtime.py monolith unexpectedly extracted")
        self.assertLess(loc, 6000, "runtime.py grew past the documented residual band")

    def test_temporary_cycle_exception_still_documented(self):
        from resolver.architecture.layers import TEMPORARY_CYCLE_EXCEPTIONS

        self.assertTrue(TEMPORARY_CYCLE_EXCEPTIONS)
        joined = " ".join(sorted(next(iter(TEMPORARY_CYCLE_EXCEPTIONS))))
        self.assertIn("adapter_priority", joined)
        self.assertIn("production_adapter_runtime", joined)

    def test_frontend_dual_source_still_gated_by_build_ui(self):
        self.assertTrue((ROOT / "scripts" / "build_ui.py").is_file())
        self.assertTrue((ROOT / "ui" / "index.html").is_file())
        self.assertTrue((ROOT / "ui" / "modules" / "ux-overhaul.js").is_file())

    def test_ai_provider_recommend_stubs_remain_honest(self):
        text = (ROOT / "resolver" / "architecture" / "ai_providers.py").read_text(encoding="utf-8")
        self.assertIn("Recommendations never bypass deterministic safety validation", text)
        self.assertIn("Local inference stub", text)


if __name__ == "__main__":
    unittest.main()
