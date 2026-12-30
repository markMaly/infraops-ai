"""ARCH-001 — freeze runtime.py importlib dual-fallback allowlist (PARTIAL DI).

New dependencies must use RUNTIME_SEAMS / RuntimePorts (composition root).
Do not add fresh globals()/importlib.import_module("resolver...") dual-fallback
sites in resolver.runtime — generated-artifact flatten still needs the legacy
allowlisted sites below until those seams are wired through composition.
"""
from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "resolver" / "runtime.py"

# Frozen allowlist of importlib.import_module("resolver...") call sites in
# runtime.py after the ARCH-001 partial cut (management_path evidence dual-fallback removed).
# Adding a new string here without routing through RUNTIME_SEAMS / RuntimePorts
# is an ARCH-001 regression — prefer composition instead.
ALLOWED_RUNTIME_IMPORTLIB_RESOLVER_MODULES: frozenset[str] = frozenset(
    {
        "resolver.application.use_cases.grafana_incident_center",
        "resolver.grafana_alert_reconciliation",
        "resolver.grafana_incident_visibility",
    }
)

# Exact source anchors (substring) so renames/moves still fail closed if a new
# dual-fallback appears without updating this freeze deliberately.
ALLOWED_RUNTIME_IMPORTLIB_ANCHORS: frozenset[str] = frozenset(
    {
        "importlib.import_module('resolver.application.use_cases.grafana_incident_center')",
        "importlib.import_module('resolver.grafana_alert_reconciliation')",
        "importlib.import_module('resolver.grafana_incident_visibility')",
    }
)

_IMPORTLIB_RESOLVER_RE = re.compile(
    r"importlib\.import_module\(\s*(['\"])(resolver(?:\.\w+)+)\1\s*\)"
)


def _runtime_importlib_resolver_modules(source: str) -> list[str]:
    return [m.group(2) for m in _IMPORTLIB_RESOLVER_RE.finditer(source)]


class Arch001RuntimeDiFreezeTests(unittest.TestCase):
    def test_runtime_importlib_resolver_sites_match_allowlist(self):
        source = RUNTIME.read_text(encoding="utf-8")
        found = _runtime_importlib_resolver_modules(source)
        self.assertEqual(
            sorted(found),
            sorted(ALLOWED_RUNTIME_IMPORTLIB_RESOLVER_MODULES),
            "ARCH-001: unexpected importlib.import_module('resolver...') in runtime.py; "
            "new deps must use RUNTIME_SEAMS / RuntimePorts (see composition.py)",
        )
        self.assertEqual(len(found), len(ALLOWED_RUNTIME_IMPORTLIB_RESOLVER_MODULES))
        for anchor in ALLOWED_RUNTIME_IMPORTLIB_ANCHORS:
            self.assertIn(anchor, source, f"missing frozen anchor: {anchor}")

    def test_no_evidence_importlib_dual_fallback_in_management_path(self):
        """Partial DI cut: management path must not reintroduce evidence importlib."""
        source = RUNTIME.read_text(encoding="utf-8")
        self.assertNotIn(
            "importlib.import_module('resolver.application.orchestration.evidence')",
            source,
        )
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "resolver_management_path_verified":
                body = ast.get_source_segment(source, node) or ""
                self.assertNotIn("import importlib", body)
                self.assertNotIn("importlib.import_module", body)
                self.assertIn("globals().get('management_path_verified')", body)
                break
        else:
            self.fail("resolver_management_path_verified missing")

    def test_composition_documents_arch001_seam_rule(self):
        from resolver.application.orchestration.composition import (
            RUNTIME_SEAMS,
            RuntimePorts,
            build_runtime_ports,
        )

        text = (ROOT / "resolver" / "application" / "orchestration" / "composition.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("ARCH-001", text)
        self.assertIn("New dependencies MUST go through RUNTIME_SEAMS / RuntimePorts", text)
        self.assertIn("resolver_management_path_verified", RUNTIME_SEAMS["evidence"])
        ports = build_runtime_ports()
        self.assertIsInstance(ports, RuntimePorts)
        from resolver.bootstrap.phase2_wiring import wire_phase2_runtime_ports
        wired = wire_phase2_runtime_ports()
        self.assertTrue(callable(wired.provider_config))
        self.assertTrue(callable(wired.provider_transport))
        self.assertTrue(callable(wired.provider_transport_config))
        self.assertTrue(issubclass(wired.provider_transport_error, Exception))


if __name__ == "__main__":
    unittest.main()
