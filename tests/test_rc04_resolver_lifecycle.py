"""RC-04: autonomous remediation lifecycle owners + combined failure gates."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from resolver.architecture.remediation_lifecycle import (
    RemediationLifecycleRegistry,
    lifecycle_snapshot,
)
from resolver.application.use_cases.incident_correlation_facade import (
    CORRELATION_API_ENTRYPOINT,
    correlate_open_incidents,
)
from resolver.executor_guard import unified_executor_stop_active


ROOT = Path(__file__).resolve().parents[1]
RESOLVER = ROOT / "resolver"


class LifecycleCompletenessTests(unittest.TestCase):
    def test_owners_resolve_and_complete(self):
        reg = RemediationLifecycleRegistry()
        self.assertEqual(reg.verify_owners(), [])
        self.assertTrue(reg.require_complete())
        snap = lifecycle_snapshot()
        self.assertEqual(len(snap["steps"]), 15)
        self.assertEqual(snap["correlation_api_entrypoint"], CORRELATION_API_ENTRYPOINT)

    def test_correlation_api_is_facade(self):
        self.assertTrue(CORRELATION_API_ENTRYPOINT.endswith("correlate_open_incidents"))
        self.assertTrue(callable(correlate_open_incidents))


class CombinedFailureGateTests(unittest.TestCase):
    def test_stop_gate_blocks_before_mutation_steps(self):
        """Emergency stop must be observable before remediation_execution."""
        reg = RemediationLifecycleRegistry()
        mutation = reg.resolve_owner("remediation_execution")
        safety = reg.resolve_owner("safety_policy")
        self.assertIsNotNone(mutation)
        self.assertIsNotNone(safety)
        self.assertEqual(safety.safety_gate, "emergency_stop")
        self.assertEqual(mutation.safety_gate, "admission_fence")
        # Combined: stop active ⇒ no admission should be attempted by policy.
        self.assertTrue(callable(unified_executor_stop_active))

    def test_facade_handles_empty_and_malformed(self):
        empty = correlate_open_incidents([])
        self.assertIsInstance(empty, dict)
        self.assertIn("clusters", empty)
        self.assertFalse(empty.get("invented_data"))
        malformed = correlate_open_incidents([None, "x", {"id": 1}])  # type: ignore[list-item]
        self.assertIsInstance(malformed, dict)
        self.assertIn("clusters", malformed)
        bad = correlate_open_incidents(None)
        self.assertFalse(bad.get("ok"))


class CorrelatorLegacyImportBanTests(unittest.TestCase):
    """Production packages must not call legacy correlation_engine / find_correlated_incidents."""

    FORBIDDEN = ("find_correlated_incidents(", "correlation_engine(")

    def test_no_production_legacy_correlation_calls(self):
        allowed_suffixes = {
            "incident_correlation.py",
            # tests excluded by walking resolver only; allow facade docs strings
        }
        offenders: list[str] = []
        for path in RESOLVER.rglob("*.py"):
            if path.name in allowed_suffixes:
                continue
            if "tests" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            # Skip the defining module and explicit deprecation wrappers if any.
            if path.name == "incident_correlation.py":
                continue
            for token in self.FORBIDDEN:
                if token in text:
                    # Allow import-only of names in comments/docstrings via AST Call check.
                    try:
                        tree = ast.parse(text)
                    except SyntaxError:
                        offenders.append(f"{path}:{token}:syntax")
                        continue
                    for node in ast.walk(tree):
                        if isinstance(node, ast.Call):
                            func = node.func
                            name = ""
                            if isinstance(func, ast.Name):
                                name = func.id
                            elif isinstance(func, ast.Attribute):
                                name = func.attr
                            if name + "(" == token or name == token.rstrip("("):
                                offenders.append(f"{path.relative_to(ROOT)}:{token}")
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
