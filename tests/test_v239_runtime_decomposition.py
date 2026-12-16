"""V2.39 M1: runtime decomposition design — contracts + thin stubs, no dump-split."""
from __future__ import annotations

import ast
import importlib
import os
import subprocess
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
        from resolver.architecture.runtime_decomposition import extract_predecessors

        for spec in RUNTIME_SLICES:
            for dep in spec.depends_on:
                self.assertIn(dep, ids)
                self.assertLess(
                    next(s.extract_order for s in RUNTIME_SLICES if s.slice_id == dep),
                    spec.extract_order,
                    msg=f"{spec.slice_id} depends on later slice {dep}",
                )
            if spec.slice_id != "tick_orchestrator":
                self.assertEqual(spec.depends_on, ())
        self.assertEqual(extract_predecessors("tick_orchestrator"), ids[:-1])
        self.assertEqual(extract_predecessors("ingest"), ())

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
        from resolver.architecture.runtime_decomposition import (
            V239_GIT_BRANCH,
            V239_PYPROJECT_MUST_REMAIN,
            V239_REBUILD_EXACT,
        )

        pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        version = pyproject["project"]["version"]
        # Lane B (V239) keeps 2.38.0; Phase 2 foundations / V2.38.1 remount tips use 2.38.1.
        # Explicit acceptance — not an EDA assertion weaken.
        head = (os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME") or "").strip()
        if not head or head == "HEAD":
            proc = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            head = proc.stdout.strip()
        if head == V239_GIT_BRANCH:
            self.assertEqual(version, V239_PYPROJECT_MUST_REMAIN)
        else:
            self.assertIn(
                version,
                {V239_PYPROJECT_MUST_REMAIN, "2.38.1"},
                msg=f"off-lane tip may be 2.38.0 or 2.38.1; got {version}",
            )
        manifest = (ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8")
        # Lane B may pin latest 2.38; foundations/remount tips pin 2.38.1 explicitly.
        self.assertTrue(
            '"latest": "2.38"' in manifest or '"latest": "2.38.1"' in manifest,
            msg="manifest latest must remain on 2.38 line",
        )
        self.assertFalse(V239_REBUILD_EXACT)
        lane = (ROOT / "docs" / "v239" / "PHASE1_SEQUENCING.md").read_text(encoding="utf-8")
        self.assertIn("not this release", lane.lower())
        self.assertIn("2.38.0", lane)
        self.assertIn("must not pick this branch", lane.lower())
        self.assertIn("#23", lane)
        self.assertIn("BUG-V238-PROD-001", lane)
        self.assertIn("V2.38.1", lane)
        self.assertIn("cherry-pick", lane.lower())
        # Mikrotik backup unit forbidden on Lane B only; foundations tips may carry it.
        if head == V239_GIT_BRANCH:
            self.assertFalse(
                (ROOT / "deploy" / "systemd" / "infraops-mikrotik-backup.service").exists()
            )

    def test_v238_auto_deploy_does_not_track_this_branch(self):
        from resolver.architecture.runtime_decomposition import (
            V238_AUTO_DEPLOY_FETCH_SPEC,
            V238_AUTO_DEPLOY_REV,
            V239_GIT_BRANCH,
            V239_LANE_PR,
            V239_MUST_NOT_MERGE_INTO,
        )

        auto_src = (ROOT / "scripts" / "auto_deploy.py").read_text(encoding="utf-8")
        self.assertIn(V238_AUTO_DEPLOY_FETCH_SPEC, auto_src)
        self.assertIn(V238_AUTO_DEPLOY_REV, auto_src)
        self.assertNotIn(V239_GIT_BRANCH, auto_src)
        self.assertNotIn("jarvis-v239", auto_src)
        self.assertNotIn("feature/jarvis-next-generation", auto_src)
        self.assertEqual(V239_LANE_PR, 23)
        self.assertEqual(
            V239_MUST_NOT_MERGE_INTO,
            ("main", "feature/jarvis-next-generation"),
        )

    def test_ci_head_is_lane_b_not_v238_refs(self):
        from resolver.architecture.runtime_decomposition import (
            V239_GIT_BRANCH,
            V239_MUST_NOT_MERGE_INTO,
        )

        head = (os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME") or "").strip()
        if not head or head == "HEAD":
            proc = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=ROOT,
                check=False,
                capture_output=True,
                text=True,
            )
            head = proc.stdout.strip()
        if not head or head == "HEAD":
            self.skipTest("detached HEAD without GitHub ref env")
        # Lane-B-only gate: push/CI on protected merge targets (main, V238 lane)
        # must skip honestly — do not fail main after merge. Real Lane B tips
        # still assert below; do not weaken those protections.
        if head in V239_MUST_NOT_MERGE_INTO:
            self.skipTest(f"lane-B-only gate; protected ref head={head}")
        if head != V239_GIT_BRANCH:
            self.skipTest(f"lane-B-only gate; head={head}")
        self.assertNotIn(head, V239_MUST_NOT_MERGE_INTO)
        self.assertEqual(head, V239_GIT_BRANCH)
        if os.environ.get("GITHUB_EVENT_NAME") in {"pull_request", "pull_request_target"}:
            base = (os.environ.get("GITHUB_BASE_REF") or "").strip()
            self.assertTrue(base, "Lane B pull request must expose its target ref")
            self.assertNotIn(base, V239_MUST_NOT_MERGE_INTO)

    def test_lane_b_pull_request_target_matrix(self):
        from unittest.mock import patch
        from resolver.architecture.runtime_decomposition import (
            V239_GIT_BRANCH,
            V239_MUST_NOT_MERGE_INTO,
        )

        for base in (*V239_MUST_NOT_MERGE_INTO, "", "feature/isolated-lane"):
            with self.subTest(base=base):
                with patch.dict(os.environ, {
                    "GITHUB_HEAD_REF": V239_GIT_BRANCH,
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_BASE_REF": base,
                }):
                    if not base or base in V239_MUST_NOT_MERGE_INTO:
                        with self.assertRaises(AssertionError):
                            self.test_ci_head_is_lane_b_not_v238_refs()
                    else:
                        self.test_ci_head_is_lane_b_not_v238_refs()

    def test_main_push_is_not_lane_b(self):
        from unittest.mock import patch

        with patch.dict(os.environ, {
            "GITHUB_HEAD_REF": "",
            "GITHUB_REF_NAME": "main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_BASE_REF": "",
        }):
            with self.assertRaises(unittest.SkipTest):
                self.test_ci_head_is_lane_b_not_v238_refs()


if __name__ == "__main__":
    unittest.main()
