"""V2.39 M1: runtime decomposition design — contracts + thin stubs, no dump-split."""
from __future__ import annotations

import ast
import importlib
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _runtime_function_names() -> set[str]:
    tree = ast.parse((ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8"))
    return {
        n.name
        for n in tree.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


class V239RuntimeDecompositionDesign(unittest.TestCase):
    def test_monolith_still_the_implementation(self):
        from resolver.architecture.runtime_decomposition import (
            IMPLEMENTATION_MODULE,
            RUNTIME_MONOLITH_MAX_LOC,
            RUNTIME_MONOLITH_MIN_LOC,
        )

        loc = len((ROOT / "resolver" / "runtime.py").read_text(encoding="utf-8").splitlines())
        self.assertGreaterEqual(loc, RUNTIME_MONOLITH_MIN_LOC)
        self.assertLess(loc, RUNTIME_MONOLITH_MAX_LOC)
        self.assertEqual(IMPLEMENTATION_MODULE, "resolver.runtime")

    def test_slice_map_is_ordered_and_unique(self):
        from resolver.architecture.runtime_decomposition import RUNTIME_SLICES, slice_ids

        ids = slice_ids()
        self.assertEqual(len(ids), len(set(ids)))
        orders = [s.extract_order for s in RUNTIME_SLICES]
        self.assertEqual(orders, sorted(orders))
        self.assertEqual(ids[-1], "tick_orchestrator")
        self.assertEqual(RUNTIME_SLICES[-1].symbols, ("resolver_tick",))

    def test_stubs_declare_unextracted_binds(self):
        runtime_fns = _runtime_function_names()
        from resolver.architecture.runtime_decomposition import RUNTIME_SLICES

        for spec in RUNTIME_SLICES:
            mod = importlib.import_module(f"resolver.runtime_slices.{spec.slice_id}")
            self.assertEqual(mod.SLICE_ID, spec.slice_id)
            self.assertEqual(mod.SYMBOLS, spec.symbols)
            self.assertIs(mod.EXTRACTED, False)
            bound = mod.bind()
            self.assertEqual(bound["implementation"], "resolver.runtime")
            self.assertIs(bound["extracted"], False)
            self.assertEqual(bound["symbols"], spec.symbols)
            for name in spec.symbols:
                self.assertIn(name, runtime_fns, msg=name)

    def test_stubs_are_thin_aliases(self):
        from resolver.architecture.runtime_decomposition import MAX_STUB_LINES, slice_ids

        slices_dir = ROOT / "resolver" / "runtime_slices"
        for slice_id in slice_ids():
            path = slices_dir / f"{slice_id}.py"
            text = path.read_text(encoding="utf-8")
            loc = len(text.splitlines())
            self.assertLessEqual(loc, MAX_STUB_LINES, msg=path.name)
            tree = ast.parse(text)
            fn_names = {
                n.name
                for n in tree.body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
            }
            self.assertEqual(fn_names, {"bind"}, msg=path.name)
            self.assertNotIn("def resolver_tick", text)
            self.assertNotIn("from resolver import runtime", text)
            self.assertNotIn("from resolver.runtime", text)

    def test_no_dump_split_tick_into_slices(self):
        owners = []
        for path in (ROOT / "resolver").rglob("*.py"):
            if "__pycache__" in path.parts:
                continue
            rel = str(path.relative_to(ROOT))
            if not (
                rel.startswith("resolver/runtime_slices/")
                or rel.startswith("resolver/architecture/runtime_decomposition")
            ):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == "resolver_tick":
                    owners.append(rel)
        self.assertEqual(owners, [])
        self.assertIn("resolver_tick", _runtime_function_names())

    def test_ji_facades_are_not_complete(self):
        from resolver.architecture.runtime_decomposition import (
            JI_ADVISORY_PANELS,
            JI_API_FACADES,
            JI_FUNCTIONAL_COUNT,
            snapshot,
        )

        self.assertEqual(JI_FUNCTIONAL_COUNT, 0)
        self.assertEqual(len(JI_API_FACADES), 5)
        self.assertEqual(len(JI_ADVISORY_PANELS), 10)
        snap = snapshot()
        self.assertTrue(snap["dump_split_forbidden"])
        self.assertFalse(snap["v239_rebuild_exact"])

    def test_version_and_manifest_stay_v238(self):
        from resolver.architecture.runtime_decomposition import V239_PYPROJECT_MUST_REMAIN, V239_REBUILD_EXACT

        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproject["project"]["version"], V239_PYPROJECT_MUST_REMAIN)
        manifest = (ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8")
        self.assertIn('"latest": "2.38"', manifest)
        self.assertFalse(V239_REBUILD_EXACT)
        lane = (ROOT / "docs" / "v239" / "PHASE1_SEQUENCING.md").read_text(encoding="utf-8")
        self.assertIn("not this release", lane.lower())
        self.assertIn("2.38.0", lane)


if __name__ == "__main__":
    unittest.main()
