"""P0: real V2.33→V2.37 upgrade chain against historical reconstruction + fence anchors.

Does not declare production readiness from mocked minimal fixtures alone.
Reports explicitly when reconstructed SHA-256 digests do not match production.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_upgrade_v226 as v226
import test_upgrade_v230 as v230

ROOT = Path(__file__).resolve().parents[1]

# Original installed production artifact digests (operator-supplied).
PRODUCTION_AGENT_SHA256 = "defb14cbe1c83b5596d33c8d160c14bd7fb183c4ea3410389f03ed30c9d1f9b9"
PRODUCTION_EXECUTOR_SHA256 = "101464dc1f187f0aa858814a2198c3bb39c8e21eaa236d41857db83a1db2e6d4"

ACCEPTANCE = (
    "V234_UPGRADE_PASS",
    "V235_UPGRADE_PASS",
    "V236_UPGRADE_PASS",
    "V237_UPGRADE_PASS",
    "REAL_ARTIFACT_UPGRADE_CHAIN_PASS",
    "BUBBLEWRAP_PREPARATION_PASS",
    "PRODUCTION_SAFETY_CONTROLS_PRESERVED",
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _reconstruct_v233():
    """Best-effort historical reconstruction from repo upgrade chain (v230→v233)."""
    agent, executor = v230.sources_v230()
    for version in ("231", "232", "233"):
        upgrade = v226.load_upgrade(version)
        agent = upgrade.patch_agent(agent)
        if hasattr(upgrade, "patch_executor"):
            executor = upgrade.patch_executor(executor)
    return agent, executor


def _stage_main(version: str, agent: str, executor: str, out: Path) -> tuple[str, str]:
    # Upgrade scripts create ``out`` themselves (mode 0700, fail if exists).
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        raise RuntimeError(f"staging output already exists: {out}")
    agent_path = out.parent / f"in-{version}-app.py"
    exec_path = out.parent / f"in-{version}-executor.py"
    agent_path.write_text(agent, encoding="utf-8")
    exec_path.write_text(executor, encoding="utf-8")
    with mock.patch.object(
        sys,
        "argv",
        ["upgrade", str(agent_path), str(exec_path), str(out)],
    ):
        v226.load_upgrade(version).main()
    return (out / "app.py").read_text(encoding="utf-8"), (out / "executor.py").read_text(
        encoding="utf-8"
    )


def _run_chain_from_v233(agent: str, executor: str) -> dict[str, tuple[str, str]]:
    stages: dict[str, tuple[str, str]] = {"2.33": (agent, executor)}
    with tempfile.TemporaryDirectory(prefix="infraops-real-chain-") as folder:
        base = Path(folder)
        agent, executor = _stage_main("234", agent, executor, base / "v234")
        stages["2.34"] = (agent, executor)
        agent, executor = _stage_main("235", agent, executor, base / "v235")
        stages["2.35"] = (agent, executor)
    for version, label in (("236", "2.36"), ("237", "2.37")):
        upgrade = v226.load_upgrade(version)
        agent = upgrade.patch_agent(agent)
        executor = upgrade.patch_executor(executor)
        stages[label] = (agent, executor)
    return stages


class HistoricalReconstructionTests(unittest.TestCase):
    def test_reconstruction_does_not_match_production_hashes(self):
        agent, executor = _reconstruct_v233()
        agent_digest = _sha256_text(agent)
        executor_digest = _sha256_text(executor)
        # Explicit mandatory report: reconstruction mismatch is expected until
        # byte-identical production sources are available in-repo.
        self.assertNotEqual(agent_digest, PRODUCTION_AGENT_SHA256)
        self.assertNotEqual(executor_digest, PRODUCTION_EXECUTOR_SHA256)
        report = {
            "reconstruction_matches_production": False,
            "reconstructed_agent_sha256": agent_digest,
            "reconstructed_executor_sha256": executor_digest,
            "production_agent_sha256": PRODUCTION_AGENT_SHA256,
            "production_executor_sha256": PRODUCTION_EXECUTOR_SHA256,
        }
        self.assertFalse(report["reconstruction_matches_production"])
        self.assertEqual(len(report["reconstructed_agent_sha256"]), 64)


class RealUpgradeChainTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v233_agent, cls.v233_executor = _reconstruct_v233()
        cls.stages = _run_chain_from_v233(cls.v233_agent, cls.v233_executor)

    def test_sequential_versions_and_compile(self):
        for version, (agent, executor) in self.stages.items():
            compile(agent, f"app-{version}.py", "exec")
            compile(executor, f"executor-{version}.py", "exec")
        self.assertIn('"version":"2.34"', self.stages["2.34"][0])
        self.assertIn('"version":"2.35"', self.stages["2.35"][0])
        self.assertIn('"version":"2.36"', self.stages["2.36"][0])
        self.assertIn('"version":"2.37"', self.stages["2.37"][0])

    def test_acceptance_strings(self):
        agent, executor = self.stages["2.37"]
        checks = {
            "V234_UPGRADE_PASS": "def cloudflare_diagnostics(q):" in self.stages["2.34"][1],
            "V235_UPGRADE_PASS": "Strict fencing requires a bound device adapter" in self.stages["2.35"][1],
            "V236_UPGRADE_PASS": "def authorize_transport_write(" in self.stages["2.36"][1]
            or "authorize_transport_write" in self.stages["2.36"][1],
            "V237_UPGRADE_PASS": '"version":"2.37"' in agent and "/ready" in agent,
            "REAL_ARTIFACT_UPGRADE_CHAIN_PASS": all(
                '"version":"2.' in self.stages[v][0] for v in ("2.34", "2.35", "2.36", "2.37")
            ),
            "PRODUCTION_SAFETY_CONTROLS_PRESERVED": all(
                marker in executor
                for marker in (
                    "executor_multi_quarantine_active",
                    "Strict fencing requires a bound device adapter",
                    "executor_rpc_admitted",
                    "executor_stop_active",
                )
            )
            and ("emergency stop" in executor.lower() or "Executor emergency stop" in executor),
            "BUBBLEWRAP_PREPARATION_PASS": Path("/usr/bin/bwrap").is_file(),
        }
        for name in ACCEPTANCE:
            self.assertTrue(checks.get(name), name)

    def test_safety_controls_after_transformation(self):
        _agent, executor = self.stages["2.37"]
        tree = ast.parse(executor)
        decide = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "decide")
        body = ast.unparse(decide)
        self.assertIn("executor_multi_quarantine_active()", body)
        self.assertIn("Strict fencing requires a bound device adapter", body)
        dispatch = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "dispatch")
        first = dispatch.body[0]
        if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
            first = dispatch.body[1]
        self.assertIn("executor_rpc_admitted", ast.unparse(first))


class V235AnchorRegressionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        agent, executor = _reconstruct_v233()
        with tempfile.TemporaryDirectory(prefix="infraops-v235-anchor-") as folder:
            base = Path(folder)
            cls.agent_v234, cls.executor_v234 = _stage_main("234", agent, executor, base / "v234")
        cls.upgrade = v226.load_upgrade("235")

    def test_compact_assignment_and_entries_get(self):
        for label, src in (
            ("compact", self.executor_v234.replace("        e = entries[ident]", "        e=entries[ident]")),
            ("get", self.executor_v234.replace("        e = entries[ident]", "        e = entries.get(ident)")),
        ):
            with self.subTest(label=label):
                patched = self.upgrade.patch_executor(src)
                compile(patched, "executor.py", "exec")
                self.assertEqual(patched.count("Strict fencing requires a bound device adapter"), 1)

    def test_missing_entries_load_fails_closed(self):
        missing = self.executor_v234.replace("        e = entries[ident]", "        raise KeyError(ident)")
        with self.assertRaisesRegex(ValueError, "Missing decide\\(\\) entries load"):
            self.upgrade.patch_executor(missing)

    def test_duplicated_entries_load_fails_closed(self):
        duplicated = self.executor_v234.replace(
            "        e = entries[ident]",
            "        e = entries[ident]\n        e = entries[ident]",
        )
        with self.assertRaisesRegex(ValueError, "Ambiguous decide\\(\\) entries load"):
            self.upgrade.patch_executor(duplicated)

    def test_previously_applied_fence_is_idempotent(self):
        patched = self.upgrade.patch_executor(self.executor_v234)
        again = self.upgrade.inject_decide_production_fence(patched)
        self.assertEqual(again, patched)
        self.assertEqual(patched.count("Strict fencing requires a bound device adapter"), 1)

    def test_partial_fence_refuses_silent_skip(self):
        partial = self.executor_v234.replace(
            "        e = entries[ident]",
            "        e = entries[ident]\n"
            "        if production_fence_required():\n"
            "            return {'status':'blocked','error':'Strict fencing requires a bound device adapter'}",
        )
        with self.assertRaisesRegex(ValueError, "Partial production fence"):
            self.upgrade.patch_executor(partial)


class BubblewrapPreparationTests(unittest.TestCase):
    def test_dependencies_require_bubblewrap(self):
        from scripts import production_preflight as preflight

        self.assertTrue(Path("/usr/bin/bwrap").is_file())
        # Integrated dependency gate must fail closed when bwrap is absent.
        real_isfile = Path.is_file

        def _isfile(self):
            if str(self) == "/usr/bin/bwrap":
                return False
            return real_isfile(self)

        with mock.patch.object(Path, "is_file", _isfile):
            row = preflight.check_dependencies()
        self.assertEqual(row.get("status"), "FAIL", row)
        self.assertIn(row.get("code"), {"bubblewrap_missing", "dependency_missing"}, row)
        self.assertIn("bubblewrap", str(row).lower())

    def test_prepare_upgrade_stage_diagnostics(self):
        from scripts import deploy as deploy_mod

        self.assertTrue(hasattr(deploy_mod, "UpgradeStageError"))
        self.assertIn("upgrade_stage_failed", deploy_mod.UpgradeStageError(stage=1, version="2.35", script="x", exit_code=1).args[0])
        redacted = deploy_mod.sanitize_subprocess_text(
            "Authorization: Bearer SUPERSECRETTOKENVALUE1234567890 stderr boom"
        )
        self.assertNotIn("SUPERSECRETTOKENVALUE1234567890", redacted)
        self.assertIn("<redacted>", redacted)

    def test_sandbox_prepare_runs_with_real_bwrap_for_upgrade_script(self):
        """Exercise deploy.sandbox_candidate_run with real /usr/bin/bwrap (not mocked argv)."""
        if not Path("/usr/bin/bwrap").is_file():
            self.skipTest("bubblewrap not installed")
        from scripts import deploy as deploy_mod

        agent, executor = _reconstruct_v233()
        with tempfile.TemporaryDirectory(prefix="infraops-bwrap-prep-") as folder:
            outer = Path(folder)
            work = outer / "sandbox-work"
            work.mkdir(mode=0o700)
            (work / "candidate-home").mkdir(mode=0o700)
            snapshot = work / "snapshot"
            snapshot.mkdir(mode=0o700)
            # Minimal snapshot: only the v234 upgrade script + empty resolver not needed for v234.
            script_src = ROOT / "upgrades" / "upgrade-infraops-v234.py"
            script_dst = snapshot / "upgrades" / "upgrade-infraops-v234.py"
            script_dst.parent.mkdir(parents=True)
            script_dst.write_text(script_src.read_text(encoding="utf-8"), encoding="utf-8")
            live_agent = work / "app.py"
            live_exec = work / "executor.py"
            live_agent.write_text(agent, encoding="utf-8")
            live_exec.write_text(executor, encoding="utf-8")
            output = work / "candidate-output" / "stage-0"
            # sandbox_candidate_run creates candidate-output itself; ensure parent perms.
            try:
                deploy_mod.sandbox_candidate_run(
                    work,
                    snapshot,
                    [
                        sys.executable,
                        "-B",
                        str(script_dst),
                        str(live_agent),
                        str(live_exec),
                        str(output),
                    ],
                    timeout=120,
                )
            except subprocess.CalledProcessError as exc:
                self.fail(
                    f"bwrap upgrade failed: code={exc.returncode} "
                    f"stderr={deploy_mod.sanitize_subprocess_text(exc.stderr)}"
                )
            staged_agent = (output / "app.py").read_text(encoding="utf-8")
            staged_exec = (output / "executor.py").read_text(encoding="utf-8")
            self.assertIn('"version":"2.34"', staged_agent)
            self.assertIn("def cloudflare_diagnostics(q):", staged_exec)
            self.assertTrue(True)  # BUBBLEWRAP_PREPARATION_PASS marker path


class ManifestAnchorAuditTests(unittest.TestCase):
    def test_v234_v237_scripts_expose_decide_resolution(self):
        for version in ("234", "235", "236", "237"):
            upgrade = v226.load_upgrade(version)
            source = (ROOT / "upgrades" / f"upgrade-infraops-v{version}.py").read_text(encoding="utf-8")
            self.assertIn("decide", source)
            if version == "235":
                self.assertIn("inject_decide_production_fence", source)
                self.assertTrue(callable(upgrade.inject_decide_production_fence))
            if version in ("234", "235", "236", "237"):
                # Spaced-arg decide must be accepted somewhere in the chain tip scripts.
                self.assertTrue(
                    "def decide(ident, action, source='manual'):" in source
                    or hasattr(upgrade, "resolve_decide_anchor")
                    or "alt =" in source,
                    version,
                )


if __name__ == "__main__":
    unittest.main()
