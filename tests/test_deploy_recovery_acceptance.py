"""Deploy recovery and advisory deadline acceptance checks."""
from __future__ import annotations

from contextlib import closing
import importlib.util
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("infraops_deploy_accept", ROOT / "scripts" / "deploy.py")
DEPLOY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEPLOY)
MANIFEST = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))


def agent(version):
    return ("HEALTH = " + repr(json.dumps({"status": "ok", "version": version})) + "\n").encode()


class DeployRecoveryAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        import subprocess

        self.git = lambda *args: subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout
        self.git("init")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        (self.repo / "deploy").mkdir()
        (self.repo / "deploy" / "manifest.json").write_text(json.dumps(MANIFEST), encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-m", "fixture")
        self.config = dict(DEPLOY.EXAMPLE)
        for key in ("agent_path", "executor_path", "state_path", "backup_root"):
            self.config[key] = str(self.base / key)
        database = self.base / "history.db"
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY)")
            db.execute("INSERT INTO evidence VALUES (1)")
            db.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
        self.config["database_paths"] = [str(database)]
        ledger = self.base / "operations.jsonl"
        ledger.write_text('{"status":"executed"}\n')
        ledger.chmod(0o600)
        self.config["executor_ledger_paths"] = [str(ledger)]
        self.config["quiescence_targets"] = [{"kind": "docker", "id": "a" * 64}]
        self.config["process_identity"] = {
            "agent": {"kind": "systemd", "unit": "infraops-agent.service"},
            "executor": {"kind": "systemd", "unit": "infraops-executor.service"},
        }
        self.config["command_cwd"] = str(self.base)
        self.config["stop_commands"] = [["true", "stop"]]
        self.config["start_commands"] = [["true", "start"]]
        Path(self.config["agent_path"]).write_bytes(agent("2.30"))
        Path(self.config["executor_path"]).write_bytes(b"original = True\n")
        patcher = mock.patch.object(DEPLOY, "observe_quiescence")
        patcher.start()
        self.addCleanup(patcher.stop)
        disable_patcher = mock.patch.object(
            DEPLOY, "disable_docker_restarts_for_quiescence", return_value=[]
        )
        restore_patcher = mock.patch.object(
            DEPLOY, "restore_docker_permanent_restart_policies", return_value=[]
        )
        disable_patcher.start()
        restore_patcher.start()
        self.addCleanup(disable_patcher.stop)
        self.addCleanup(restore_patcher.stop)

    def test_sla_1800_seconds_in_production_config(self):
        cfg = json.loads(
            (ROOT / "deploy" / "production.config.example.json").read_text(encoding="utf-8")
        )
        self.assertEqual(cfg["ai"]["advisory_deadline_seconds"], 1800)
        self.assertEqual(cfg["ai"]["wol_idle_seconds"], 1800)
        from resolver.architecture.ai_providers import (
            DEFAULT_AI_ADVISORY_DEADLINE_SECONDS,
            WOL_IDLE_SLA_SECONDS,
        )

        self.assertEqual(DEFAULT_AI_ADVISORY_DEADLINE_SECONDS, 1800)
        self.assertEqual(WOL_IDLE_SLA_SECONDS, 1800)

    def test_auto_recover_clears_safe_pending_and_stale_lock(self):
        original = {
            key: DEPLOY.digest(value) for key, value in DEPLOY.installed_sources(self.config).items()
        }
        marker = DEPLOY.pending_path(self.config)
        marker.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "commit": "a" * 40,
                    "backup": str(self.base / "backup"),
                    "original_hashes": original,
                    "candidate_hashes": {"agent_path": "b" * 64},
                }
            ),
            encoding="utf-8",
        )
        marker.chmod(0o600)
        lock = DEPLOY.apply_lock_path(self.config)
        lock.mkdir(parents=True)
        report = DEPLOY.reconcile_interrupted_deploy(self.config)
        self.assertEqual(report["status"], "auto_recovered")
        self.assertFalse(marker.exists())
        self.assertFalse(lock.exists())
        # Subsequent plan admission succeeds.
        plan = DEPLOY.make_plan(self.repo, self.config, "HEAD")
        self.assertEqual(plan["commit"], self.git("rev-parse", "HEAD").decode().strip())

    def test_hash_drift_fail_closed(self):
        marker = DEPLOY.pending_path(self.config)
        marker.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "commit": "a" * 40,
                    "backup": str(self.base / "backup"),
                    "original_hashes": {
                        "agent_path": "0" * 64,
                        "executor_path": "1" * 64,
                    },
                }
            ),
            encoding="utf-8",
        )
        marker.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "live sources drifted"):
            DEPLOY.reconcile_interrupted_deploy(self.config)
        self.assertTrue(marker.exists())

    def test_candidate_start_fail_closed(self):
        original = {
            key: DEPLOY.digest(value) for key, value in DEPLOY.installed_sources(self.config).items()
        }
        marker = DEPLOY.pending_path(self.config)
        marker.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "commit": "a" * 40,
                    "backup": str(self.base / "backup"),
                    "original_hashes": original,
                    "candidate_start_attempted": True,
                }
            ),
            encoding="utf-8",
        )
        marker.chmod(0o600)
        with self.assertRaisesRegex(RuntimeError, "candidate startup attempted"):
            DEPLOY.require_no_pending(self.config)

    def test_hybrid_ai_twenty_two_e2e_still_present(self):
        import importlib.util

        path = ROOT / "tests" / "test_hybrid_ai_e2e_matrix.py"
        spec = importlib.util.spec_from_file_location("hybrid_ai_e2e_matrix", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(len(module.HYBRID_AI_E2E_MATRIX), 22)

    def test_freeze_registries_empty(self):
        from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
        from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})


if __name__ == "__main__":
    unittest.main()
