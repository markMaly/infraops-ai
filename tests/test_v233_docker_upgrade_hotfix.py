"""V2.33→V2.37 mixed Docker Compose + systemd deploy/rollback hotfix acceptance."""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("infraops_deploy_docker_hotfix", ROOT / "scripts" / "deploy.py")
DEPLOY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DEPLOY)

AUTO_SPEC = importlib.util.spec_from_file_location("infraops_auto_deploy_docker_hotfix", ROOT / "scripts" / "auto_deploy.py")
AUTO = importlib.util.module_from_spec(AUTO_SPEC)
with mock.patch.dict(sys.modules, {"deploy": DEPLOY}):
    AUTO_SPEC.loader.exec_module(AUTO)


def agent(version: str) -> bytes:
    return ("HEALTH = " + repr(json.dumps({"status": "ok", "version": version})) + "\n").encode()


class V233DockerUpgradeHotfixTests(unittest.TestCase):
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
        manifest = json.loads((ROOT / "deploy" / "manifest.json").read_text(encoding="utf-8"))
        (self.repo / "deploy" / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (self.repo / "upgrades").mkdir()
        for name in ("upgrade-infraops-v236.py", "upgrade-infraops-v237.py"):
            src = ROOT / "upgrades" / name
            if src.is_file():
                (self.repo / "upgrades" / name).write_bytes(src.read_bytes())
        self.commit()

        self.old_container = "a" * 64
        self.new_container = "b" * 64
        self.config = dict(DEPLOY.EXAMPLE)
        for key in ("agent_path", "executor_path", "state_path", "backup_root"):
            self.config[key] = str(self.base / key)
        self.database = self.base / "history.db"
        with sqlite3.connect(self.database) as db:
            db.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY)")
            db.execute("INSERT INTO evidence VALUES (1)")
        self.config["database_paths"] = [str(self.database)]
        ledger = self.base / "operations.jsonl"
        ledger.write_text('{"status":"executed"}\n')
        ledger.chmod(0o600)
        self.config["executor_ledger_paths"] = [str(ledger)]
        self.config["quiescence_targets"] = [
            {"kind": "docker", "id": self.old_container},
            {"kind": "systemd", "id": "infraops-executor-v24.service"},
        ]
        self.config["process_identity"] = {
            "agent": {
                "kind": "docker",
                "container_id": self.old_container,
                "compose_service": "agent",
                "compose_project": "infraops-ai",
            },
            "executor": {"kind": "systemd", "unit": "infraops-executor-v24.service"},
        }
        self.config["command_cwd"] = str(self.base)
        self.config["stop_commands"] = [["true", "stop"]]
        self.config["start_commands"] = [["true", "start"]]
        Path(self.config["agent_path"]).write_bytes(agent("2.33"))
        Path(self.config["executor_path"]).write_bytes(b"original = True\n")
        self.config_path = self.base / "infraops-deploy.json"
        self.config_path.write_text(json.dumps({k: self.config[k] for k in DEPLOY.EXAMPLE}), encoding="utf-8")
        self.config_path.chmod(0o600)

        self.quiescence = mock.patch.object(DEPLOY, "observe_quiescence").start()
        self.addCleanup(mock.patch.stopall)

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

    def _mounts(self, cid):
        return [
            {
                "Type": "bind",
                "Source": str(self.base / "app-src"),
                "Destination": "/opt/infraops-ai",
                "RW": True,
            },
            {
                "Type": "bind",
                "Source": str(self.base / "data"),
                "Destination": "/opt/infraops-ai/data",
                "RW": True,
            },
        ]

    def test_v233_config_migration_fills_missing_enrollment_fields(self):
        legacy = {
            "agent_path": "/opt/infraops/app.py",
            "executor_path": "/opt/infraops/executor.py",
            "state_path": str(self.base / "state.json"),
            "backup_root": str(self.base / "backups"),
            "command_cwd": "/opt/infraops",
            "stop_commands": [["true", "stop"]],
            "start_commands": [["true", "start"]],
            "health_url": "http://127.0.0.1:8090/health",
        }
        facts = {
            "database_paths": [str(self.database)],
            "executor_ledger_paths": [str(self.base / "operations.jsonl")],
            "quiescence_targets": [
                {"kind": "docker", "id": self.old_container},
                {"kind": "systemd", "id": "infraops-executor-v24.service"},
            ],
            "process_identity": {
                "agent": {
                    "kind": "docker",
                    "container_id": self.old_container,
                    "compose_service": "agent",
                    "compose_project": "infraops-ai",
                },
                "executor": {"kind": "systemd", "unit": "infraops-executor-v24.service"},
            },
            "agent_path": str(self.base / "agent_path"),
            "executor_path": str(self.base / "executor_path"),
            "command_cwd": str(self.base),
        }
        migrated, changed = DEPLOY.migrate_v233_deploy_config(dict(legacy), host_facts=facts, discover=False)
        self.assertTrue(changed)
        self.assertEqual(migrated["database_paths"], facts["database_paths"])
        self.assertEqual(migrated["process_identity"]["agent"]["kind"], "docker")
        self.assertEqual(migrated["agent_path"], facts["agent_path"])

        path = self.base / "legacy-deploy.json"
        payload = dict(legacy)
        payload["state_path"] = str(self.base / "state2.json")
        payload["backup_root"] = str(self.base / "backups2")
        path.write_text(json.dumps(payload), encoding="utf-8")
        path.chmod(0o600)
        loaded = DEPLOY.load_config(path, host_facts=facts, persist_migration=True, discover=False)
        self.assertEqual(loaded["process_identity"]["executor"]["unit"], "infraops-executor-v24.service")
        persisted = json.loads(path.read_text(encoding="utf-8"))
        self.assertIn("database_paths", persisted)
        self.assertIn("quiescence_targets", persisted)

    def test_collect_process_specs_mixed_docker_and_systemd(self):
        agent_path = self.config["agent_path"]
        executor_path = self.config["executor_path"]

        def reader(pid):
            if pid == 4242:
                return {
                    "pid": pid,
                    "exe": "/usr/bin/python3",
                    "cmdline_exact": f"/usr/bin/python3\x00{agent_path}".encode(),
                }
            return {
                "pid": pid,
                "exe": "/usr/bin/python3",
                "cmdline_exact": f"/usr/bin/python3\x00{executor_path}".encode(),
            }

        docker_obs = {
            "container_id": self.old_container,
            "status": "running",
            "pid": 4242,
            "restart_policy": "no",
            "compose_service": "agent",
            "compose_project": "infraops-ai",
            "mounts": self._mounts(self.old_container),
        }
        with mock.patch.object(DEPLOY, "_docker_inspect_identity", return_value=docker_obs), mock.patch.object(
            DEPLOY, "_systemd_main_pid", return_value=5252
        ):
            rows = DEPLOY.collect_process_specs(self.config, identity_reader=reader)
        by_role = {row["role"]: row for row in rows}
        self.assertEqual(by_role["agent"]["kind"], "docker")
        self.assertEqual(by_role["agent"]["container_id"], self.old_container)
        self.assertEqual(by_role["agent"]["compose_service"], "agent")
        self.assertEqual(by_role["agent"]["host_pid"], 4242)
        self.assertEqual(by_role["executor"]["kind"], "systemd")
        self.assertEqual(by_role["executor"]["unit"], "infraops-executor-v24.service")

    def test_mixed_deploy_recreates_container_preserves_mounts_and_rebinds_identity(self):
        plan = self.plan()
        sources = {
            "agent_path": agent("2.37"),
            "executor_path": b"updated = True\n",
        }
        mounts = self._mounts(self.old_container)

        def inspect(cid):
            if cid == self.old_container:
                return {
                    "container_id": cid,
                    "status": "running",
                    "pid": 111,
                    "restart_policy": "no",
                    "compose_service": "agent",
                    "compose_project": "infraops-ai",
                    "mounts": mounts,
                }
            if cid == self.new_container:
                return {
                    "container_id": cid,
                    "status": "running",
                    "pid": 222,
                    "restart_policy": "no",
                    "compose_service": "agent",
                    "compose_project": "infraops-ai",
                    "mounts": mounts,
                }
            raise RuntimeError("unexpected container " + cid)

        with mock.patch.object(DEPLOY, "snapshot_docker_mounts", return_value={"agent": DEPLOY.docker_mount_fingerprint(mounts)}), mock.patch.object(
            DEPLOY, "resolve_compose_container", return_value=self.new_container
        ), mock.patch.object(DEPLOY, "_docker_inspect_identity", side_effect=inspect), mock.patch.object(
            DEPLOY, "lifecycle"
        ) as lifecycle, mock.patch.object(DEPLOY, "check_health") as health, mock.patch.object(
            DEPLOY, "check_production_readiness"
        ) as ready:
            backup = DEPLOY.install(self.config, plan, sources, config_path=str(self.config_path))

        self.assertTrue(backup.is_dir())
        self.assertEqual(
            [c.args[1] for c in lifecycle.call_args_list],
            ["stop_commands", "start_commands"],
        )
        health.assert_called_once_with(self.config, plan["target"])
        ready.assert_called_once()
        self.assertEqual(self.config["process_identity"]["agent"]["container_id"], self.new_container)
        self.assertEqual(self.config["quiescence_targets"][0]["id"], self.new_container)
        persisted = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["process_identity"]["agent"]["container_id"], self.new_container)
        self.assertEqual(Path(self.config["agent_path"]).read_bytes(), sources["agent_path"])
        self.assertFalse(DEPLOY.pending_path(self.config).exists())

    def test_recovery_restart_rebinds_docker_identity_before_pending_clear(self):
        """Codex P2: failure after stop but before candidate start must rebind on recovery."""
        plan = self.plan()
        sources = {"agent_path": agent("2.37"), "executor_path": b"updated = True\n"}
        mounts = self._mounts(self.old_container)
        original = DEPLOY.installed_sources(self.config)

        def boom(*_a, **_k):
            raise RuntimeError("backup_failed")

        with mock.patch.object(
            DEPLOY, "snapshot_docker_mounts", return_value={"agent": DEPLOY.docker_mount_fingerprint(mounts)}
        ), mock.patch.object(DEPLOY, "deployment_database_backup", side_effect=boom), mock.patch.object(
            DEPLOY, "resolve_compose_container", return_value=self.new_container
        ), mock.patch.object(
            DEPLOY,
            "_docker_inspect_identity",
            return_value={
                "container_id": self.new_container,
                "status": "running",
                "pid": 333,
                "restart_policy": "no",
                "compose_service": "agent",
                "compose_project": "infraops-ai",
                "mounts": mounts,
            },
        ), mock.patch.object(DEPLOY, "lifecycle") as lifecycle, mock.patch.object(DEPLOY, "check_health") as health:
            with self.assertRaisesRegex(RuntimeError, "backup_failed|original sources restored"):
                DEPLOY.install(self.config, plan, sources, config_path=str(self.config_path))

        self.assertEqual(DEPLOY.installed_sources(self.config), original)
        self.assertFalse(DEPLOY.pending_path(self.config).exists())
        self.assertEqual(self.config["process_identity"]["agent"]["container_id"], self.new_container)
        self.assertEqual(self.config["quiescence_targets"][0]["id"], self.new_container)
        persisted = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["process_identity"]["agent"]["container_id"], self.new_container)
        self.assertEqual(
            [c.args[1] for c in lifecycle.call_args_list],
            ["stop_commands", "start_commands"],
        )
        health.assert_called_once_with(self.config, plan["current"])

    def test_rollback_path_still_fail_closed_after_candidate_start(self):
        plan = self.plan()
        sources = {"agent_path": agent("2.37"), "executor_path": b"updated = True\n"}
        mounts = self._mounts(self.old_container)
        with mock.patch.object(
            DEPLOY, "snapshot_docker_mounts", return_value={"agent": DEPLOY.docker_mount_fingerprint(mounts)}
        ), mock.patch.object(DEPLOY, "resolve_compose_container", return_value=self.new_container), mock.patch.object(
            DEPLOY,
            "_docker_inspect_identity",
            return_value={
                "container_id": self.new_container,
                "status": "running",
                "pid": 222,
                "restart_policy": "no",
                "compose_service": "agent",
                "compose_project": "infraops-ai",
                "mounts": mounts,
            },
        ), mock.patch.object(DEPLOY, "lifecycle"), mock.patch.object(DEPLOY, "check_health"), mock.patch.object(
            DEPLOY, "check_production_readiness", side_effect=RuntimeError("Production readiness NO_GO")
        ):
            with self.assertRaisesRegex(RuntimeError, "database compatibility|rollback incomplete"):
                DEPLOY.install(self.config, plan, sources, config_path=str(self.config_path))
        self.assertEqual(DEPLOY.installed_sources(self.config), sources)
        self.assertTrue(DEPLOY.pending_path(self.config).exists())

    def test_github_gpg_merge_requires_ssh_parent_and_pinned_key(self):
        commit = "c" * 40
        with mock.patch.object(AUTO, "_ssh_verify_commit", side_effect=subprocess.CalledProcessError(1, "git")):
            with mock.patch.object(
                AUTO, "_commit_parents_and_sig_kind", return_value=(["p" * 40], "pgp")
            ):
                with self.assertRaisesRegex(ValueError, "gpg_signature_requires_merge_commit"):
                    AUTO._verify_github_gpg_merge_commit("/repo", "/signers", commit)
        with mock.patch.object(AUTO, "_ssh_verify_commit", side_effect=subprocess.CalledProcessError(1, "git")):
            with mock.patch.object(
                AUTO, "_commit_parents_and_sig_kind", return_value=(["p" * 40, "q" * 40], "pgp")
            ):
                with self.assertRaisesRegex(ValueError, "merge_commit_missing_ssh_signed_parent"):
                    AUTO._verify_github_gpg_merge_commit("/repo", "/signers", commit)

        calls = {"n": 0}

        def ssh(repo, signers, sha):
            calls["n"] += 1
            if sha == "p" * 40:
                return b""
            raise subprocess.CalledProcessError(1, "git")

        with mock.patch.object(AUTO, "_ssh_verify_commit", side_effect=ssh), mock.patch.object(
            AUTO, "_commit_parents_and_sig_kind", return_value=(["p" * 40, "q" * 40], "pgp")
        ), mock.patch("subprocess.run") as run:
            # import key, fingerprint listing, git verify-commit
            run.side_effect = [
                mock.Mock(returncode=0, stdout=b"", stderr=b""),
                mock.Mock(
                    returncode=0,
                    stdout=f"fpr:::::::::{AUTO.GITHUB_WEB_FLOW_FINGERPRINT}:\n".encode(),
                    stderr=b"",
                ),
                mock.Mock(returncode=0, stdout=b"Good signature\n", stderr=b"using RSA key B5690EEEBB952194\n"),
            ]
            self.assertTrue(AUTO._verify_github_gpg_merge_commit("/repo", "/signers", commit))
            self.assertGreaterEqual(calls["n"], 1)

    def test_verify_signed_revision_ssh_still_preferred(self):
        with mock.patch.object(AUTO, "_ssh_verify_commit") as ssh, mock.patch.object(
            AUTO, "_verify_github_gpg_merge_commit"
        ) as gpg:
            AUTO.verify_signed_revision("/repo", "/signers", "a" * 40)
        ssh.assert_called_once()
        gpg.assert_not_called()

    def test_cloud_only_install_consumed_by_preflight(self):
        from scripts.production_preflight import check_production_config

        result = check_production_config(ROOT / "deploy" / "production.config.example.json")
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result.get("cloud_only_install_consumed"))

    def test_auto_deploy_defaults_production_config_path(self):
        self.assertEqual(
            AUTO.resolve_production_config_path(env={}),
            AUTO.DEFAULT_PRODUCTION_CONFIG,
        )
        self.assertEqual(
            str(AUTO.resolve_production_config_path(env={})),
            "/root/infraops-production.config.json",
        )
        override = AUTO.resolve_production_config_path(
            env={"INFRAOPS_PRODUCTION_CONFIG": "/root/custom-production.config.json"}
        )
        self.assertEqual(str(override), "/root/custom-production.config.json")
        unit = (ROOT / "deploy" / "systemd" / "infraops-auto-deploy.service").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "Environment=INFRAOPS_PRODUCTION_CONFIG=/root/infraops-production.config.json",
            unit,
        )
        self.assertIn("Environment=INFRAOPS_DEPLOY_CONFIG=/root/infraops-deploy.json", unit)
        self.assertIn(
            "Environment=INFRAOPS_RELEASE_AUTH=/root/infraops-release-authorization.json",
            unit,
        )
        self.assertIn("Environment=INFRAOPS_SIGNERS=/etc/infraops-allowed-signers", unit)
        self.assertIn("Environment=INFRAOPS_REPO=/opt/infraops-auto", unit)

    def test_v233_migration_shared_by_manual_and_auto_load_config(self):
        """Both install.sh and auto_deploy.py call deploy.load_config (migration entry)."""
        install = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")
        self.assertIn("scripts/deploy.py", install)
        self.assertIn("--production-config", install)
        self.assertIn("/root/infraops-production.config.json", install)
        auto_src = (ROOT / "scripts" / "auto_deploy.py").read_text(encoding="utf-8")
        self.assertIn("load_config(args.config)", auto_src)
        self.assertIn("resolve_production_config_path()", auto_src)
        self.assertIn("migrate_v233_deploy_config", (ROOT / "scripts" / "deploy.py").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
