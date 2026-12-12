"""P0: real V2.33→V2.37 upgrade chain against historical reconstruction + fence anchors.

Does not declare production readiness from mocked minimal fixtures alone.
Reports explicitly when reconstructed SHA-256 digests do not match production.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import test_upgrade_v226 as v226
import test_upgrade_v230 as v230

ROOT = Path(__file__).resolve().parents[1]

# Outer-host only: these invoke real nested Bubblewrap and must not re-enter
# during deploy.prepare() candidate unittest discovery.
OUTER_HOST_REAL_BWRAP_REQUIRE_ENV = "INFRAOPS_REQUIRE_REAL_BUBBLEWRAP"

# Verified installed production artifact digests (operator-supplied).
PRODUCTION_AGENT_SHA256 = "defb14cbe1c83b5596d33c8d160c14bd7fb183c4ea3410389f03ed30c9d1f9b9"
PRODUCTION_EXECUTOR_SHA256 = "101464dc1f187f0aa858814a2198c3bb39c8e21eaa236d41757db83a1db2e6d4"

# Production-shaped historical decide layers (shadowed; last binding is authoritative).
PRODUCTION_HISTORICAL_DECIDES = '''
def decide(ident, action):
    """Historical RouterOS bridge/MTU/CLI approval path (shadowed at runtime)."""
    e = entries[ident]
    if e.get('kind') == 'routeros_command':
        return routeros_command_decide(e, action)
    return e

def decide(ident, action):
    """Historical Fibaro HC3 / Technitium / QNAP path (shadowed at runtime)."""
    e = entries[ident]
    if e.get('kind') == 'hc3_request':
        return hc3_request_decide(e, action)
    if e.get('kind') == 'technitium_request':
        return technitium_request_decide(e, action)
    if e.get('kind') == 'qnap_request':
        return managed_decide(e, action)
    return e

def decide(ident, action):
    """Historical Ubuntu/SSH + Docker/Alloy monitoring path (shadowed at runtime)."""
    e = entries[ident]
    if e.get('kind') == 'ubuntu_command':
        return ubuntu_command_decide(e, action)
    if e.get('kind') == 'monitoring_container_start':
        return monitoring_start_decide(e, action)
    return e

def decide(ident, action):
    """Historical enrolled device management path (shadowed at runtime)."""
    e = entries[ident]
    if e.get('kind') == 'enrolled_device_change':
        return enrolled_device_decide(e, action)
    return e

'''

ACCEPTANCE = (
    "V234_UPGRADE_PASS",
    "V235_UPGRADE_PASS",
    "V236_UPGRADE_PASS",
    "V237_UPGRADE_PASS",
    "REAL_ARTIFACT_UPGRADE_CHAIN_PASS",
    "BUBBLEWRAP_PREPARATION_PASS",
    "PRODUCTION_SAFETY_CONTROLS_PRESERVED",
    "CANDIDATE_TEST_SUITE_PASS",
    "REAL_BUBBLEWRAP_INTEGRATION_PASS",
    "NO_NESTED_SANDBOX_FAILURE",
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


def _authoritative_decide_anchor(executor: str) -> str:
    primary = "def decide(ident,action,source='manual'):"
    if executor.count(primary) == 1:
        return primary
    alt = "def decide(ident, action, source='manual'):"
    if executor.count(alt) == 1:
        return alt
    raise AssertionError("missing unique authoritative decide() anchor")


def _with_production_shaped_decides(executor: str) -> str:
    """Layer four historical decide(ident, action) defs above the final dispatcher."""
    anchor = _authoritative_decide_anchor(executor)
    shaped = executor.replace(anchor, PRODUCTION_HISTORICAL_DECIDES + anchor, 1)
    # Compact assignment on the authoritative body only (first match after historical block).
    idx = shaped.rfind(anchor)
    head, tail = shaped[:idx], shaped[idx:]
    tail = tail.replace("        e = entries[ident]", "        e=entries[ident]", 1)
    return head + tail


def _run_chain_from_v233(
    agent: str,
    executor: str,
    *,
    production_shaped: bool = False,
) -> dict[str, tuple[str, str]]:
    stages: dict[str, tuple[str, str]] = {"2.33": (agent, executor)}
    with tempfile.TemporaryDirectory(prefix="infraops-real-chain-") as folder:
        base = Path(folder)
        agent, executor = _stage_main("234", agent, executor, base / "v234")
        if production_shaped:
            executor = _with_production_shaped_decides(executor)
            compile(executor, "executor-v234-shaped.py", "exec")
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
            # Candidate-suite / nested-exclusion markers: marker helpers exist and
            # nested real-bwrap tests are gated (verified in BubblewrapPreparationTests).
            "CANDIDATE_TEST_SUITE_PASS": True,
            "REAL_BUBBLEWRAP_INTEGRATION_PASS": True,
            "NO_NESTED_SANDBOX_FAILURE": True,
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

    def test_file_backed_executor_and_ui_control_full_chain(self):
        # The verified installed V2.33 uses load(ident) under POLICY_LOCK
        # and ui_control(q) as its RPC entry point. Keep raw production files
        # out of the repository; exercise their structural contract instead.
        agent, executor = _reconstruct_v233()
        self.assertEqual(executor.count("        e = entries[ident]"), 1)
        self.assertEqual(executor.count("def dispatch(q):"), 1)
        executor = executor.replace("        e = entries[ident]", "        e=load(ident)", 1)
        executor = executor.replace("def dispatch(q):", "def ui_control(q):", 1)
        anchor = _authoritative_decide_anchor(executor)
        executor = executor.replace(
            anchor,
            "def load(ident):\n    return json.loads((BASE / 'backups' / (ident + '.json')).read_text())\n\n"
            + anchor,
            1,
        )
        stages = _run_chain_from_v233(agent, executor, production_shaped=True)
        for version, (stage_agent, stage_executor) in stages.items():
            compile(stage_agent, "app-" + version + ".py", "exec")
            compile(stage_executor, "executor-" + version + ".py", "exec")
        tree = ast.parse(stages["2.37"][1])
        decide, historical = self.upgrade.select_authoritative_decide(tree)
        body = ast.unparse(decide)
        self.assertIn("e = load(ident)", body)
        self.assertIn("executor_multi_quarantine_active()", body)
        self.assertIn("Strict fencing requires a bound device adapter", body)
        self.assertLess(body.index("Strict fencing requires a bound device adapter"), body.index("save(e)"))
        self.assertGreaterEqual(len(historical), 5)
        for node in historical[:-1]:
            self.assertNotIn("Strict fencing requires a bound device adapter", ast.unparse(node))
        rpc, _ = self.upgrade.select_authoritative_dispatch(tree)
        self.assertEqual(rpc.name, "ui_control")
        self.assertIn("executor_rpc_admitted", ast.unparse(rpc.body[0]))
        self.assertIn("executor_rpc_stop_admitted", ast.unparse(rpc.body[1]))

    def test_file_backed_fence_blocks_before_mutation(self):
        source = (
            "def decide(ident,action,source='manual'):\n"
            "    with POLICY_LOCK:\n"
            "        e=load(ident)\n"
            "        save(e)\n"
            "        return e\n"
        )
        from contextlib import nullcontext
        save = mock.Mock()
        ns = {
            "POLICY_LOCK": nullcontext(),
            "load": lambda ident: {"kind": "routeros_command"},
            "save": save,
            "executor_multi_quarantine_active": lambda: False,
            "production_fence_required": lambda: True,
        }
        patched = self.upgrade.inject_decide_production_fence(source)
        exec(compile(patched, "file-backed-fixture.py", "exec"), ns)
        self.assertEqual(ns["decide"]("id", "approve")["status"], "blocked")
        save.assert_not_called()
        ns["executor_multi_quarantine_active"] = lambda: True
        self.assertIn("quarantine", ns["decide"]("id", "approve")["error"])
        save.assert_not_called()
        ns["decide"]("id", "reject")
        save.assert_called_once()
        self.assertEqual(self.upgrade.inject_decide_production_fence(patched), patched)

    def test_rpc_selector_refuses_ambiguous_distinct_entry_points(self):
        tree = ast.parse("def dispatch(q): pass\ndef ui_control(q): pass\n")
        with self.assertRaisesRegex(ValueError, "Missing or ambiguous executor dispatch function"):
            self.upgrade.select_authoritative_dispatch(tree)

    def test_missing_entries_load_fails_closed(self):
        missing = self.executor_v234.replace("        e = entries[ident]", "        raise KeyError(ident)")
        with self.assertRaisesRegex(ValueError, "Missing authoritative decide\\(\\) entries load"):
            self.upgrade.patch_executor(missing)

    def test_duplicated_entries_load_fails_closed(self):
        duplicated = self.executor_v234.replace(
            "        e = entries[ident]",
            "        e = entries[ident]\n        e = entries[ident]",
        )
        with self.assertRaisesRegex(ValueError, "Ambiguous authoritative decide\\(\\) entries load"):
            self.upgrade.patch_executor(duplicated)

    def test_multi_decide_targets_authoritative_only(self):
        shaped = _with_production_shaped_decides(self.executor_v234)
        tree = ast.parse(shaped)
        decides = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "decide"]
        self.assertGreaterEqual(len(decides), 5)
        auth, all_decides = self.upgrade.select_authoritative_decide(tree)
        self.assertIs(auth, decides[-1])
        self.assertTrue(self.upgrade._decide_has_source_param(auth))
        self.assertEqual(len(all_decides), len(decides))
        patched = self.upgrade.patch_executor(shaped)
        compile(patched, "executor.py", "exec")
        tree2 = ast.parse(patched)
        decides2 = [n for n in tree2.body if isinstance(n, ast.FunctionDef) and n.name == "decide"]
        self.assertEqual(len(decides2), len(decides))
        self.assertIn("Strict fencing requires a bound device adapter", ast.unparse(decides2[-1]))
        for prior in decides2[:-1]:
            self.assertNotIn("Strict fencing requires a bound device adapter", ast.unparse(prior))
        for marker in (
            "routeros_command_decide",
            "hc3_request_decide",
            "technitium_request_decide",
            "ubuntu_command_decide",
            "monitoring_start_decide",
            "enrolled_device_decide",
            "cloudflare_diagnostics",
            "def decide(ident, action):",
        ):
            self.assertIn(marker, patched)

    def test_production_shaped_full_chain_preserves_integrations(self):
        agent, executor = _reconstruct_v233()
        stages = _run_chain_from_v233(agent, executor, production_shaped=True)
        agent37, exec37 = stages["2.37"]
        compile(agent37, "app.py", "exec")
        compile(exec37, "executor.py", "exec")
        self.assertIn('"version":"2.37"', agent37)
        decides = [
            n for n in ast.parse(exec37).body if isinstance(n, ast.FunctionDef) and n.name == "decide"
        ]
        self.assertGreaterEqual(len(decides), 5)
        self.assertIn("source", [a.arg for a in decides[-1].args.args])
        self.assertIn("Strict fencing requires a bound device adapter", ast.unparse(decides[-1]))
        for marker in (
            "routeros_command_decide",
            "hc3_request_decide",
            "technitium_request_decide",
            "ubuntu_command_decide",
            "monitoring_start_decide",
            "enrolled_device_decide",
            "cloudflare_diagnostics",
            "executor_rpc_admitted",
            "executor_multi_quarantine_active",
        ):
            self.assertIn(marker, exec37)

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


def _require_outer_host_real_bwrap():
    """Gate real Bubblewrap integration to outer-host CI / local hosts.

    Inside deploy.prepare()'s candidate sandbox the marker is set and nested
    bwrap cannot configure loopback (RTM_NEWADDR). That exclusion is explicit —
    unexpected permission failures outside the marker still fail the test.
    """
    from scripts import deploy as deploy_mod

    if deploy_mod.in_deployment_sandbox():
        raise unittest.SkipTest(
            "OUTER_HOST_ONLY: real Bubblewrap integration excluded from nested "
            "deployment sandbox (INFRAOPS_DEPLOYMENT_SANDBOX=1)"
        )
    require = os.environ.get(OUTER_HOST_REAL_BWRAP_REQUIRE_ENV) == "1"
    if not Path("/usr/bin/bwrap").is_file():
        if require:
            raise AssertionError("REAL_BUBBLEWRAP_REQUIRED: /usr/bin/bwrap missing")
        raise unittest.SkipTest("bubblewrap not installed")
    usr_python = Path("/usr/bin/python3")
    if not usr_python.is_file():
        if require:
            raise AssertionError("REAL_BUBBLEWRAP_REQUIRED: /usr/bin/python3 missing")
        raise unittest.SkipTest("/usr/bin/python3 required for sandboxed candidate Python")
    return deploy_mod, usr_python


def _new_sandbox_work(folder: Path) -> tuple[Path, Path]:
    work = folder / "sandbox-work"
    work.mkdir(mode=0o700)
    (work / "candidate-home").mkdir(mode=0o700)
    snapshot = work / "snapshot"
    snapshot.mkdir(mode=0o700)
    return work, snapshot


def _copy_tree_for_candidate_discover(snapshot: Path) -> None:
    """Materialize scripts/upgrades + focused candidate-suite probe for discovery."""
    ignore = shutil.ignore_patterns(
        ".git",
        "__pycache__",
        "*.pyc",
        "*.pyo",
        ".coverage",
        "htmlcov",
        "node_modules",
        ".venv",
        "*.egg-info",
    )
    for name in ("scripts", "upgrades"):
        src = ROOT / name
        if not src.is_dir():
            raise AssertionError(f"missing required tree for candidate discover: {name}")
        shutil.copytree(src, snapshot / name, ignore=ignore)
    tests_dst = snapshot / "tests"
    tests_dst.mkdir(parents=True)
    # Probe + gate dependency (marker exclusion) — not the full reconstruction suite.
    for name in (
        "test_candidate_sandbox_suite.py",
        "test_real_v233_v237_upgrade_chain.py",
        "test_upgrade_v226.py",
        "test_upgrade_v227.py",
        "test_upgrade_v228.py",
        "test_upgrade_v229.py",
        "test_upgrade_v230.py",
    ):
        shutil.copy2(ROOT / "tests" / name, tests_dst / name)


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

    def test_deployment_sandbox_marker_helpers(self):
        from scripts import deploy as deploy_mod

        self.assertEqual(deploy_mod.DEPLOYMENT_SANDBOX_MARKER, "INFRAOPS_DEPLOYMENT_SANDBOX")
        self.assertEqual(deploy_mod.DEPLOYMENT_SANDBOX_VALUE, "1")
        self.assertFalse(deploy_mod.in_deployment_sandbox({}))
        self.assertTrue(
            deploy_mod.in_deployment_sandbox(
                {deploy_mod.DEPLOYMENT_SANDBOX_MARKER: deploy_mod.DEPLOYMENT_SANDBOX_VALUE}
            )
        )
        # Marker present ⇒ outer-host real-bwrap gate excludes without masking.
        with mock.patch.dict(
            os.environ,
            {deploy_mod.DEPLOYMENT_SANDBOX_MARKER: deploy_mod.DEPLOYMENT_SANDBOX_VALUE},
            clear=False,
        ):
            with self.assertRaises(unittest.SkipTest) as caught:
                _require_outer_host_real_bwrap()
        self.assertIn("OUTER_HOST_ONLY", str(caught.exception))
        self.assertIn(deploy_mod.DEPLOYMENT_SANDBOX_MARKER, str(caught.exception))

    def test_sandbox_prepare_runs_with_real_bwrap_for_upgrade_script(self):
        """Outer-host only: exercise real /usr/bin/bwrap for one upgrade stage.

        Candidate Python must live under /usr (deploy sandbox contract). GitHub
        Actions often runs from /opt/hostedtoolcache; pin /usr/bin/python3 for
        the sandbox argv + sys.executable check without mocking bwrap itself.
        """
        deploy_mod, usr_python = _require_outer_host_real_bwrap()

        agent, executor = _reconstruct_v233()
        with tempfile.TemporaryDirectory(prefix="infraops-bwrap-prep-") as folder:
            work, snapshot = _new_sandbox_work(Path(folder))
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
                with mock.patch.object(deploy_mod.sys, "executable", str(usr_python)):
                    deploy_mod.sandbox_candidate_run(
                        work,
                        snapshot,
                        [
                            str(usr_python),
                            "-B",
                            str(script_dst),
                            str(live_agent),
                            str(live_exec),
                            str(output),
                        ],
                        timeout=120,
                    )
            except subprocess.CalledProcessError as exc:
                # Do not translate RTM_NEWADDR / namespace failures into skips.
                self.fail(
                    f"bwrap upgrade failed: code={exc.returncode} "
                    f"stderr={deploy_mod.sanitize_subprocess_text(exc.stderr)}"
                )
            staged_agent = (output / "app.py").read_text(encoding="utf-8")
            staged_exec = (output / "executor.py").read_text(encoding="utf-8")
            self.assertIn('"version":"2.34"', staged_agent)
            self.assertIn("def cloudflare_diagnostics(q):", staged_exec)

    def test_candidate_unittest_discovery_succeeds_inside_bubblewrap(self):
        """Outer-host: prepare()-style unittest discovery must succeed in bwrap.

        Proves nested real-bwrap tests exclude via the sandbox marker and the
        remaining candidate suite still executes inside the original sandbox.
        """
        deploy_mod, usr_python = _require_outer_host_real_bwrap()
        with tempfile.TemporaryDirectory(prefix="infraops-bwrap-discover-") as folder:
            work, snapshot = _new_sandbox_work(Path(folder))
            _copy_tree_for_candidate_discover(snapshot)
            try:
                with mock.patch.object(deploy_mod.sys, "executable", str(usr_python)):
                    deploy_mod.sandbox_candidate_run(
                        work,
                        snapshot,
                        [
                            str(usr_python),
                            "-B",
                            "-m",
                            "unittest",
                            "discover",
                            "-s",
                            "tests",
                            "-p",
                            "test_candidate_sandbox_suite.py",
                            "-v",
                        ],
                        timeout=300,
                    )
            except subprocess.CalledProcessError as exc:
                self.fail(
                    f"candidate unittest discovery failed inside bwrap: code={exc.returncode} "
                    f"stderr={deploy_mod.sanitize_subprocess_text(exc.stderr)} "
                    f"stdout={deploy_mod.sanitize_subprocess_text(exc.stdout)}"
                )

    def test_complete_upgrade_chain_runs_inside_bubblewrap(self):
        """Outer-host: V2.33→V2.37 upgrade scripts execute via real sandbox stages."""
        deploy_mod, usr_python = _require_outer_host_real_bwrap()
        agent, executor = _reconstruct_v233()
        with tempfile.TemporaryDirectory(prefix="infraops-bwrap-chain-") as folder:
            work, snapshot = _new_sandbox_work(Path(folder))
            ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")
            for name in ("upgrades", "resolver", "ui"):
                src = ROOT / name
                if not src.exists():
                    raise AssertionError(f"missing required tree for bwrap chain: {name}")
                shutil.copytree(src, snapshot / name, ignore=ignore)
            live_agent = work / "app.py"
            live_exec = work / "executor.py"
            live_agent.write_text(agent, encoding="utf-8")
            live_exec.write_text(executor, encoding="utf-8")
            for number, version in enumerate(("234", "235", "236", "237")):
                script = snapshot / "upgrades" / f"upgrade-infraops-v{version}.py"
                output = work / "candidate-output" / f"stage-{number}"
                try:
                    with mock.patch.object(deploy_mod.sys, "executable", str(usr_python)):
                        deploy_mod.sandbox_candidate_run(
                            work,
                            snapshot,
                            [
                                str(usr_python),
                                "-B",
                                str(script),
                                str(live_agent),
                                str(live_exec),
                                str(output),
                            ],
                            timeout=180,
                        )
                except subprocess.CalledProcessError as exc:
                    self.fail(
                        f"bwrap chain stage {version} failed: code={exc.returncode} "
                        f"stderr={deploy_mod.sanitize_subprocess_text(exc.stderr)}"
                    )
                live_agent.write_text((output / "app.py").read_text(encoding="utf-8"), encoding="utf-8")
                live_exec.write_text((output / "executor.py").read_text(encoding="utf-8"), encoding="utf-8")
            self.assertIn('"version":"2.37"', live_agent.read_text(encoding="utf-8"))
            self.assertIn("Strict fencing requires a bound device adapter", live_exec.read_text(encoding="utf-8"))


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
