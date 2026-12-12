"""Phase XI §14/§15: E2E deploy + application rollback acceptance (CI-isolated).

Uses real deploy.install / release_authorization / deployment_gates entrypoints.
External docker/systemctl quiescence and live HTTP readiness are stubbed only
where the fixture has no production services. Does not fill auto-recovery
registries and does not perform merge/deploy.
"""
from __future__ import annotations

import importlib.util
import io
import json
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("infraops_deploy_xi", ROOT / "scripts" / "deploy.py")
DEPLOY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEPLOY)
MANIFEST = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))


def agent(version: str) -> bytes:
    return ("HEALTH = " + repr(json.dumps({"status": "ok", "version": version})) + "\n").encode()


class V237DeployRollbackAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.repo = self.base / "repo"
        self.repo.mkdir()
        self.git("init")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        (self.repo / "deploy").mkdir()
        (self.repo / "deploy" / "manifest.json").write_text(json.dumps(MANIFEST), encoding="utf-8")
        (self.repo / "upgrades").mkdir()
        # Minimal route script for prepare integrity checks when used.
        for name in ("upgrade-infraops-v236.py", "upgrade-infraops-v237.py"):
            src = ROOT / "upgrades" / name
            if src.is_file():
                (self.repo / "upgrades" / name).write_bytes(src.read_bytes())
        self.commit()
        self.config = dict(DEPLOY.EXAMPLE)
        for key in ("agent_path", "executor_path", "state_path", "backup_root"):
            self.config[key] = str(self.base / key)
        self.database = self.base / "history.db"
        with sqlite3.connect(self.database) as db:
            db.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY)")
            db.execute("INSERT INTO evidence VALUES (1)")
            db.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": True, "auto_mode": "safe"}),),
            )
            # Historical recovery evidence that must survive backups.
            db.execute(
                """CREATE TABLE recovery_execution_claims(
                    dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT,
                    fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT,
                    policy_version TEXT, state TEXT, observed REAL)"""
            )
            db.execute(
                """CREATE TABLE recovery_execution_journal(
                    seq INTEGER PRIMARY KEY, dispatch TEXT, state TEXT, observed REAL, detail TEXT)"""
            )
            db.execute(
                "INSERT INTO recovery_execution_claims VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "b" * 64,
                    "INC-HIST",
                    1,
                    "service:dns1",
                    3,
                    "hist-exec",
                    "start",
                    "{}",
                    "1",
                    "resolved",
                    1.0,
                ),
            )
            db.execute(
                "INSERT INTO recovery_execution_journal VALUES (?,?,?,?,?)",
                (1, "b" * 64, "resolved", 1.0, "{}"),
            )
            db.execute(
                """CREATE TABLE platform_fences(
                    token INTEGER PRIMARY KEY, target TEXT, state TEXT, observed REAL)"""
            )
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?)",
                (3, "service:dns1", "released", 1.0),
            )
        self.config["database_paths"] = [str(self.database)]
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
        Path(self.config["agent_path"]).write_bytes(agent("2.36"))
        Path(self.config["executor_path"]).write_bytes(b"original = True\n")
        patcher = mock.patch.object(DEPLOY, "observe_quiescence")
        self.quiescence = patcher.start()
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
        bind_patcher = mock.patch.object(
            DEPLOY,
            "bind_production_runtime_profile",
            return_value={
                "production_config_path": "/root/infraops-production.config.json",
                "operating_mode": "shadow",
                "agent_env": {"action": "unchanged"},
                "agent_env_file": "/etc/infraops/agent.env",
                "physical_writes_authorized": False,
            },
        )
        verify_patcher = mock.patch.object(
            DEPLOY,
            "verify_production_runtime_profile",
            return_value={
                "status": "PASS",
                "failures": [],
                "acceptance": {
                    "SHADOW_MODE_ENFORCED": True,
                    "PHYSICAL_WRITES_BLOCKED": True,
                    "CLOUD_ONLY_AI_READY": True,
                    "PRODUCTION_PROFILE_APPLIED": True,
                },
            },
        )
        bind_patcher.start()
        verify_patcher.start()
        self.addCleanup(bind_patcher.stop)
        self.addCleanup(verify_patcher.stop)

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.repo), *args],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-m", "fixture")
        return self.git("rev-parse", "HEAD").decode().strip()

    def plan(self):
        return DEPLOY.make_plan(self.repo, self.config, "HEAD")

    def candidate_sources(self, version="2.37"):
        return {
            "agent_path": agent(version),
            "executor_path": b'updated = True\n# phase-xi-candidate\n',
        }

    def reset_install_fixture(self):
        marker = DEPLOY.pending_path(self.config)
        if marker.exists():
            DEPLOY.clear_pending(self.config)
        Path(self.config["agent_path"]).write_bytes(agent("2.36"))
        Path(self.config["executor_path"]).write_bytes(b"original = True\n")
        state = Path(self.config["state_path"])
        if state.exists():
            state.unlink()

    def test_s14_happy_path_install_preserves_recovery_history(self):
        """§14 steps 11–18: backup, install, hashes, readiness stub, preserved history."""
        plan = self.plan()
        sources = self.candidate_sources()
        with mock.patch.object(DEPLOY, "lifecycle") as lifecycle, mock.patch.object(
            DEPLOY, "check_health"
        ) as health, mock.patch.object(DEPLOY, "check_production_readiness") as ready:
            backup = DEPLOY.install(self.config, plan, sources)
        self.assertEqual(Path(self.config["agent_path"]).read_bytes(), sources["agent_path"])
        self.assertEqual(Path(self.config["executor_path"]).read_bytes(), sources["executor_path"])
        state = json.loads(Path(self.config["state_path"]).read_text(encoding="utf-8"))
        self.assertEqual(state["commit"], plan["commit"])
        self.assertEqual(state["version"], plan["target"])
        self.assertEqual(state["hashes"]["agent_path"], DEPLOY.digest(sources["agent_path"]))
        self.assertEqual(state["hashes"]["executor_path"], DEPLOY.digest(sources["executor_path"]))
        self.assertFalse(DEPLOY.pending_path(self.config).exists())
        # Live DB recovery history untouched by install (backup is copy-only).
        with sqlite3.connect(self.database) as db:
            claim = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                ("b" * 64,),
            ).fetchone()
            fence = db.execute(
                "SELECT state FROM platform_fences WHERE token=?",
                (3,),
            ).fetchone()
            stop = json.loads(
                db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0]
            )
        self.assertEqual(claim[0], "resolved")
        self.assertEqual(fence[0], "released")
        self.assertIs(stop["emergency_stop"], True)
        manifest = json.loads((backup / "deployment.json").read_text(encoding="utf-8"))
        self.assertEqual(len(manifest["database_backups"]), 1)
        backup_db = backup / manifest["database_backups"][0]["file"]
        with sqlite3.connect(backup_db) as db:
            self.assertEqual(
                db.execute(
                    "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                    ("b" * 64,),
                ).fetchone()[0],
                "resolved",
            )
        self.assertEqual(
            [c.args[1] for c in lifecycle.call_args_list],
            ["stop_commands", "start_commands"],
        )
        health.assert_called_once_with(self.config, plan["target"])
        ready.assert_called_once()

    def test_s14_gates_require_signature_auth_and_preflight(self):
        from scripts import deployment_gates as gates
        from scripts import release_authorization as auth

        commit = self.git("rev-parse", "HEAD").decode().strip()
        auth_path = self.base / "auth.json"
        auth.write_authorization(
            auth_path, commit=commit, operator="phase-xi", scope="software_install_only", force=True
        )
        verified = auth.verify_candidate_authorized(auth_path, commit)
        report = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization=verified,
            preflight_decision="GO",
            readiness_decision="GO",
        )
        self.assertEqual(report["decision"], "GO")
        self.assertFalse(report["physical_writes_authorized"])

        expired = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization=auth.verify_candidate_authorized(auth_path, commit, now=10**12),
            preflight_decision="GO",
            readiness_decision="GO",
        )
        self.assertEqual(expired["decision"], "NO_GO")
        self.assertIn("release_authorization", expired["failed"])

        unauthorized = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization=auth.verify_candidate_authorized(auth_path, "c" * 40),
            preflight_decision="GO",
            readiness_decision="GO",
        )
        self.assertEqual(unauthorized["decision"], "NO_GO")

        bad_sig = gates.evaluate_software_install_gates(
            signature_ok=False,
            authorization=verified,
            preflight_decision="GO",
            readiness_decision="GO",
        )
        self.assertEqual(bad_sig["decision"], "NO_GO")
        self.assertIn("trusted_signature", bad_sig["failed"])

    def test_s14_failed_preflight_causes_zero_lifecycle(self):
        Path(self.config["database_paths"][0]).write_bytes(b"not sqlite")
        with mock.patch.object(DEPLOY, "lifecycle") as lifecycle:
            with self.assertRaises((ValueError, sqlite3.DatabaseError)):
                DEPLOY.install(self.config, self.plan(), self.candidate_sources())
            lifecycle.assert_not_called()
        self.assertFalse(Path(self.config["backup_root"]).exists())

    def test_s15_matrix_failure_boundaries(self):
        """§15 required failure scenarios — restore/pending/stop semantics."""
        cases = []

        # Invalid candidate hash after write → restore originals before start.
        plan = self.plan()
        sources = self.candidate_sources()
        original = DEPLOY.installed_sources(self.config)
        real_write = DEPLOY.atomic_write
        tampered = {"done": False}

        def write_then_tamper(path, data, metadata=None):
            real_write(path, data, metadata)
            if (
                not tampered["done"]
                and path == Path(self.config["executor_path"])
                and data == sources["executor_path"]
            ):
                Path(self.config["agent_path"]).write_bytes(b"tampered-candidate")
                tampered["done"] = True

        with mock.patch.object(DEPLOY, "atomic_write", side_effect=write_then_tamper), mock.patch.object(
            DEPLOY, "lifecycle"
        ) as lifecycle, mock.patch.object(DEPLOY, "check_health"), mock.patch.object(
            DEPLOY, "check_production_readiness"
        ):
            with self.assertRaisesRegex(RuntimeError, "Candidate hash mismatch|original sources restored"):
                DEPLOY.install(self.config, plan, sources)
        self.assertEqual(DEPLOY.installed_sources(self.config), original)
        self.assertEqual(lifecycle.call_args_list[0].args[1], "stop_commands")
        cases.append("incorrect_artifact_hash")

        # Failed readiness after healthy start attempt → keep candidate, pending retained.
        self.reset_install_fixture()
        plan = self.plan()
        sources = self.candidate_sources()
        with mock.patch.object(DEPLOY, "lifecycle"), mock.patch.object(
            DEPLOY, "check_health"
        ), mock.patch.object(
            DEPLOY, "check_production_readiness", side_effect=RuntimeError("Production readiness NO_GO")
        ):
            with self.assertRaisesRegex(RuntimeError, "rollback incomplete|database compatibility"):
                DEPLOY.install(self.config, plan, sources)
        self.assertEqual(DEPLOY.installed_sources(self.config), sources)
        self.assertTrue(DEPLOY.pending_path(self.config).exists())
        marker = json.loads(DEPLOY.pending_path(self.config).read_text(encoding="utf-8"))
        self.assertTrue(marker.get("candidate_start_attempted"))
        # Must not blindly restore older sources over possibly migrated DB.
        cases.append("failed_readiness")

        # Wrong running version (health mismatch) after start → same fail-closed policy.
        self.reset_install_fixture()
        plan = self.plan()
        sources = self.candidate_sources()
        with mock.patch.object(DEPLOY, "lifecycle"), mock.patch.object(
            DEPLOY, "check_health", side_effect=RuntimeError("Health/version check failed for 2.37")
        ), mock.patch.object(DEPLOY, "check_production_readiness"):
            with self.assertRaisesRegex(RuntimeError, "database compatibility|rollback incomplete"):
                DEPLOY.install(self.config, plan, sources)
        self.assertEqual(DEPLOY.installed_sources(self.config), sources)
        self.assertTrue(DEPLOY.pending_path(self.config).exists())
        cases.append("wrong_running_version")

        # Failed startup / interrupted before candidate write → safe auto-recovery.
        self.reset_install_fixture()
        plan = self.plan()
        with mock.patch.object(DEPLOY, "lifecycle", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                DEPLOY.install(self.config, plan, self.candidate_sources())
        self.assertTrue(DEPLOY.pending_path(self.config).exists())
        report = DEPLOY.reconcile_interrupted_deploy(self.config)
        self.assertEqual(report["status"], "auto_recovered")
        self.assertFalse(DEPLOY.pending_path(self.config).exists())
        cases.append("interrupted_deployment")

        # Missing dependency / lifecycle executable → no backup, no stop.
        self.reset_install_fixture()
        # Clear leftover backup_root from prior cases so absence assertion is meaningful.
        backup_root = Path(self.config["backup_root"])
        if backup_root.exists():
            for child in backup_root.iterdir():
                if child.is_dir():
                    for nested in child.rglob("*"):
                        if nested.is_file():
                            nested.unlink()
                    # leave dirs; existence of root is ok if empty of new install
        self.config["stop_commands"] = [["/nonexistent/infraops-stop"]]
        before_backups = set(backup_root.glob("*")) if backup_root.exists() else set()
        with mock.patch.object(DEPLOY, "lifecycle") as lifecycle:
            with self.assertRaisesRegex(ValueError, "executable unavailable"):
                DEPLOY.install(self.config, self.plan(), self.candidate_sources())
            lifecycle.assert_not_called()
        after_backups = set(backup_root.glob("*")) if backup_root.exists() else set()
        self.assertEqual(after_backups, before_backups)
        cases.append("missing_dependency")

        # Invalid candidate set (metadata-only mismatch).
        self.config["stop_commands"] = [["true", "stop"]]
        self.reset_install_fixture()
        plan = self.plan()
        plan["route"] = []
        with mock.patch.object(DEPLOY, "lifecycle") as lifecycle:
            with self.assertRaisesRegex(ValueError, "Metadata-only"):
                DEPLOY.install(self.config, plan, self.candidate_sources())
            lifecycle.assert_not_called()
        cases.append("invalid_candidate")

        # Failed migration admission (partial ledger) must NO_GO before install path.
        from scripts import schema_migration_admission as admit

        with sqlite3.connect(self.database) as db:
            db.execute("DROP TABLE recovery_execution_claims")
        with self.assertRaisesRegex(RuntimeError, "partial_v237_ledger_corrupt"):
            admit.admit_upgrade_schema(
                installed_version="2.36",
                candidate_version="2.37",
                database_paths=[self.database],
            )
        cases.append("failed_migration")

        expected = {
            "incorrect_artifact_hash",
            "failed_readiness",
            "wrong_running_version",
            "interrupted_deployment",
            "missing_dependency",
            "invalid_candidate",
            "failed_migration",
        }
        self.assertEqual(set(cases), expected)

    def test_s15_never_auto_restores_db_from_older_backup_after_candidate_start(self):
        plan = self.plan()
        sources = self.candidate_sources()
        with mock.patch.object(DEPLOY, "lifecycle"), mock.patch.object(
            DEPLOY, "check_health", side_effect=RuntimeError("offline")
        ), mock.patch.object(DEPLOY, "check_production_readiness"), mock.patch.object(
            DEPLOY, "deployment_database_backup"
        ) as db_backup:
            db_backup.return_value = [
                {
                    "source": str(self.database),
                    "file": "history.db.bak",
                    "sha256": "deadbeef",
                    "automatic_restore": False,
                }
            ]
            # Create a fake backup file that would be dangerous to auto-apply.
            # install creates backup dir before calling deployment_database_backup.
            with self.assertRaisesRegex(RuntimeError, "database compatibility"):
                DEPLOY.install(self.config, plan, sources)
        # Live database must still be the original file identity (not replaced).
        with sqlite3.connect(self.database) as db:
            self.assertEqual(
                db.execute("SELECT id FROM evidence").fetchall(),
                [(1,)],
            )
            row = db.execute(
                "SELECT state FROM recovery_execution_claims WHERE dispatch=?",
                ("b" * 64,),
            ).fetchone()
        self.assertEqual(row[0], "resolved")
        self.assertEqual(DEPLOY.installed_sources(self.config), sources)


if __name__ == "__main__":
    unittest.main()
