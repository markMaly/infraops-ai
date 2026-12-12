"""Phase XXI: typed mutation results — callers must distinguish applied vs verified."""
from __future__ import annotations

import ast
import unittest
from pathlib import Path

from resolver.production_device_adapters import (
    MUTATION_OUTCOMES,
    _production_write_verified,
    _typed_from_helper,
)
from resolver.software_rollback_contracts import MUTATION_OUTCOMES as CONTRACT_MUTATION_OUTCOMES
from resolver.software_rollback_contracts import TYPED_OUTCOMES, TypedMutationResult


ROOT = Path(__file__).resolve().parents[1]


class Phase21TypedMutationAuditTests(unittest.TestCase):
    def test_mutation_outcome_sets_aligned(self):
        self.assertEqual(MUTATION_OUTCOMES, CONTRACT_MUTATION_OUTCOMES)
        self.assertIn("confirmed_applied", MUTATION_OUTCOMES)
        self.assertNotIn("verified_automatic_repair", MUTATION_OUTCOMES)
        self.assertIn("verified", TYPED_OUTCOMES)
        self.assertNotIn("confirmed_applied", TYPED_OUTCOMES)

    def test_typed_helper_never_promotes_applied_to_verified(self):
        applied = _typed_from_helper("applied", before={"x": 1}, after={"x": 2}, dispatched=True)
        self.assertEqual(applied["outcome"], "confirmed_applied")
        self.assertFalse(
            _production_write_verified(
                {
                    "kind": "ambiguous_mutation",
                    "outcome": "ambiguous_mutation",
                    "detail": {"mutation": applied, "independent_verified": False},
                }
            )
        )
        verified = {
            "status": "ok",
            "kind": "verified_automatic_repair",
            "outcome": "verified_automatic_repair",
            "detail": {"mutation": applied, "independent_verified": True},
        }
        self.assertTrue(_production_write_verified(verified))

    def test_typed_mutation_result_rejects_verified_label(self):
        with self.assertRaises(ValueError):
            TypedMutationResult("verified_automatic_repair")
        row = TypedMutationResult("confirmed_applied", observed={"ok": True})
        self.assertEqual(row.outcome, "confirmed_applied")
        self.assertNotEqual(row.outcome, "verified")

    def test_production_write_call_sites_return_verified_bool(self):
        """Static audit: production_*_write success is verified-only boolean."""
        path = ROOT / "resolver" / "production_device_adapters.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        targets = {
            "production_service_write",
            "production_docker_write",
            "production_maintenance_write",
        }
        found = set()
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name in targets:
                found.add(node.name)
                returns = [
                    n for n in ast.walk(node) if isinstance(n, ast.Return) and n.value is not None
                ]
                # At least one return path must go through verified helper or False.
                text = ast.get_source_segment(path.read_text(encoding="utf-8"), node) or ""
                self.assertIn("_production_write_verified", text, node.name)
                self.assertTrue(returns, node.name)
        self.assertEqual(found, targets)


if __name__ == "__main__":
    unittest.main()
