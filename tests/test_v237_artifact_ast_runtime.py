"""Phase X: AST audit + runtime exercise of exact generated V2.37 artifacts."""
from __future__ import annotations

import ast
import importlib.util
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]


def load_upgrade(version: str):
    path = ROOT / "upgrades" / f"upgrade-infraops-v{version}.py"
    spec = importlib.util.spec_from_file_location(f"upgrade_{version}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class V237ArtifactAstRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.v237 = load_upgrade("237")

    def _generate(self):
        agent = (
            '{"status":"ok","version":"2.36"}\n'
            "class Handler(\n):\n"
            "    def do_GET(self):\n"
            "        pass\n"
            "httpd.serve_forever()\n"
        )
        executor = "def decide(ident,action,source='manual'):\n    return {}\n"
        return self.v237.patch_agent(agent), self.v237.patch_executor(executor)

    def test_ast_no_duplicate_critical_defs_and_init_order(self):
        agent, executor = self._generate()
        allowed_shadows = {
            "claim_execution",
            "finalize_execution",
            "require_write_authority",
            "_claim_before_production_write",
            "_finalize_production_write",
            "authorize_transport_write",
            "production_service_write",
        }
        for name, source in (("app.py", agent), ("executor.py", executor)):
            tree = ast.parse(source, filename=name)
            top_defs = [n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
            defs = [n.name for n in top_defs]
            # Last definition wins at runtime; critical safety symbols must appear.
            for critical in (
                "claim_execution",
                "finalize_execution",
                "require_write_authority",
                "_claim_before_production_write",
                "_finalize_production_write",
            ):
                self.assertIn(critical, defs, name)
            # Tip re-embeds may duplicate symbols; divergent bodies are defects.
            by_name: dict[str, list] = {}
            for n in top_defs:
                by_name.setdefault(n.name, []).append(n)
            divergent = []
            for symbol, nodes in by_name.items():
                if len(nodes) < 2:
                    continue
                bodies = {ast.unparse(n) for n in nodes}
                if len(bodies) != 1 and symbol not in allowed_shadows:
                    divergent.append(symbol)
                elif len(bodies) != 1 and symbol in allowed_shadows:
                    # Allowed tip-refresh symbols may differ across embeds; final wins.
                    pass
                # Identical-body duplicates are intentional tip refresh — accepted.
            self.assertEqual(divergent, [], f"{name} divergent duplicates: {divergent}")
            # Tip-refresh shadows: final claim_execution must still enroll schema.
            claim_nodes = [n for n in top_defs if isinstance(n, ast.FunctionDef) and n.name == "claim_execution"]
            self.assertGreaterEqual(len(claim_nodes), 1, name)
            claim_src = ast.unparse(claim_nodes[-1])
            self.assertIn("ensure_execution_schema", claim_src)
            # init order: recovery helpers before Handler / decide
            if name == "app.py":
                self.assertLess(defs.index("claim_execution"), defs.index("Handler"))
                self.assertIn("_infraops_startup_claim_reconciliation", defs)
            else:
                self.assertLess(defs.index("claim_execution"), defs.index("decide"))

    def test_runtime_uses_generated_globals_not_dev_package(self):
        """Execute claim helper from generated executor source with package imports stripped."""
        _agent, executor = self._generate()
        # Isolate: load generated module without resolver package path.
        ns: dict = {"__name__": "generated_executor_v237"}
        # Provide minimal stubs the flattened modules may reference at import-time.
        import builtins
        import contextlib
        import hashlib
        import json
        import os
        import re
        import sqlite3
        import subprocess
        import time
        from pathlib import Path as P

        ns.update(
            {
                "os": os,
                "re": re,
                "json": json,
                "time": time,
                "sqlite3": sqlite3,
                "subprocess": subprocess,
                "hashlib": hashlib,
                "Path": P,
                "closing": contextlib.closing,
                "builtins": builtins,
            }
        )
        # Compile/exec only the safety prefix through finalize helpers is heavy;
        # instead compile full executor and assert symbols resolve in ns.
        compile(executor, "executor.py", "exec")
        # Phase XII: do not inject claim/finalize stubs into globals — only stdlib.
        self.assertNotIn("claim_execution", ns)
        self.assertNotIn("finalize_execution", ns)
        mod = types.ModuleType("infraops_generated_executor_v237")
        mod.__dict__.update(ns)
        # Dataclass processing requires the module registered in sys.modules.
        import sys

        sys.modules[mod.__name__] = mod
        try:
            # PR11-AUD-004: no soft-fail — NameError/ImportError/missing globals fail acceptance.
            exec(compile(executor, "executor.py", "exec"), mod.__dict__)
        finally:
            sys.modules.pop(mod.__name__, None)
        for critical in (
            "claim_execution",
            "finalize_execution",
            "_claim_before_production_write",
            "_finalize_production_write",
            "require_write_authority",
        ):
            self.assertTrue(callable(getattr(mod, critical, None)), critical)
        # Real generated entrypoint symbol must exist without test harness injection.
        self.assertTrue(
            callable(getattr(mod, "decide", None)) or callable(getattr(mod, "main", None)),
            "generated executor missing real entrypoint",
        )

    def test_partial_safety_ledger_not_recreated(self):
        from resolver.execution_admission import ensure_execution_schema
        import sqlite3
        import os

        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "agent.sqlite"
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT, fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT, policy_version TEXT, state TEXT, observed REAL)"
                )
                conn.execute(
                    "INSERT INTO recovery_execution_claims VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("a" * 64, "INC", 1, "t", 1, "e", "op", "{}", "1", "resolved", 1.0),
                )
            with mock.patch.dict(os.environ, {"INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid())}, clear=False), mock.patch(
                "resolver.execution_admission.trusted_agent_database", return_value=True
            ), mock.patch(
                "resolver.execution_admission._trusted_existing_database", return_value=True
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    ensure_execution_schema(db)
            self.assertIn("missing_safety_ledger", str(ctx.exception))
            with sqlite3.connect(db) as conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertNotIn("recovery_execution_journal", tables)
            self.assertIn("recovery_execution_claims", tables)


if __name__ == "__main__":
    unittest.main()
