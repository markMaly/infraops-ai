"""V2.33→V2.37 mixed Docker Compose and systemd deploy/rollback acceptance."""
from __future__ import annotations

from contextlib import closing
import importlib.util
import json
import os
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


class V233MixedDeploymentUpgradeTests(unittest.TestCase):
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
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY)")
            db.execute("INSERT INTO evidence VALUES (1)")
            db.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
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

        self._quiescence_patcher = mock.patch.object(DEPLOY, "observe_quiescence")
        self.quiescence = self._quiescence_patcher.start()
        mock.patch.object(
            DEPLOY,
            "bind_production_runtime_profile",
            return_value={
                "production_config_path": "/root/infraops-production.config.json",
                "operating_mode": "shadow",
                "agent_env": {"action": "unchanged"},
                "agent_env_file": "/etc/infraops/agent.env",
                "physical_writes_authorized": False,
            },
        ).start()
        mock.patch.object(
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
        ).start()
        # Do not mock disable/restore restart helpers here — several tests exercise them
        # for real with local docker inspect/update patches.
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

    @unittest.skipUnless(os.name == "posix", "requires POSIX deployment paths; mandatory on Linux")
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

    @unittest.skipUnless(os.name == "posix", "requires POSIX process and artifact ownership; mandatory on Linux")
    def test_collect_process_specs_mixed_docker_and_systemd(self):
        import hashlib
        import importlib.machinery

        agent_path = self.config["agent_path"]
        executor_path = self.config["executor_path"]
        agent_digest = hashlib.sha256(Path(agent_path).read_bytes()).hexdigest()
        inside = "/app/" + Path(agent_path).name
        namespace_artifact = Path("/proc/4242/root") / inside.lstrip("/")

        def reader(pid):
            if pid == 4242:
                # Docker enrolled agent must expose the in-namespace script path.
                return {
                    "pid": pid,
                    "exe": "/usr/bin/python3",
                    "cmdline_exact": b"/usr/bin/python3\x00" + inside.encode(),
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
            "restart_policy": "unless-stopped",
            "compose_service": "agent",
            "compose_project": "infraops-ai",
            "mounts": self._mounts(self.old_container),
        }
        real_is_file = Path.is_file
        real_is_symlink = Path.is_symlink

        def fake_is_file(self):
            if self == namespace_artifact:
                return True
            return real_is_file(self)

        def fake_is_symlink(self):
            if self == namespace_artifact:
                return False
            return real_is_symlink(self)

        def fake_sha256(path):
            if Path(path) in (namespace_artifact, Path(agent_path)):
                return agent_digest
            raise AssertionError(f"unexpected sha256 path {path}")

        loader = importlib.machinery.SourceFileLoader
        real_exec = loader.exec_module

        def patched_exec(self, module):
            real_exec(self, module)
            if str(getattr(self, "path", "")).endswith("production_readiness.py"):
                module.file_sha256 = fake_sha256

        with mock.patch.object(DEPLOY, "_docker_inspect_identity", return_value=docker_obs), mock.patch.object(
            DEPLOY, "_systemd_main_pid", return_value=5252
        ), mock.patch.object(Path, "is_file", fake_is_file), mock.patch.object(
            Path, "is_symlink", fake_is_symlink
        ), mock.patch.object(loader, "exec_module", patched_exec):
            rows = DEPLOY.collect_process_specs(self.config, identity_reader=reader)
        by_role = {row["role"]: row for row in rows}
        self.assertEqual(by_role["agent"]["kind"], "docker")
        self.assertEqual(by_role["agent"]["container_id"], self.old_container)
        self.assertEqual(by_role["agent"]["compose_service"], "agent")
        self.assertEqual(by_role["agent"]["host_pid"], 4242)
        self.assertEqual(by_role["agent"]["namespace_artifact_path"], str(namespace_artifact))
        self.assertEqual(by_role["agent"]["namespace_artifact_sha256"], agent_digest)
        self.assertEqual(by_role["executor"]["kind"], "systemd")
        self.assertEqual(by_role["executor"]["unit"], "infraops-executor-v24.service")

    def _policy_state(self, mounts):
        """Exact production restart-policy state machine for behavioral install tests."""
        # New container starts as temporary no until restore (covers recovery/recreate paths).
        state = {self.old_container: "unless-stopped", self.new_container: "no"}
        updates = []

        def inspect(cid):
            if cid not in state:
                raise RuntimeError("unexpected container " + cid)
            # Recreated/restored containers are running; quiesced enrolled id may be exited.
            if cid == self.new_container:
                status = "running"
            elif state[cid] == "no":
                status = "exited"
            else:
                status = "running"
            pid = 0 if status == "exited" else (111 if cid == self.old_container else 222)
            return {
                "container_id": cid,
                "status": status,
                "pid": pid,
                "restart_policy": state[cid],
                "compose_service": "agent",
                "compose_project": "infraops-ai",
                "mounts": mounts,
            }

        def update(cid, policy, **_kw):
            updates.append((cid, policy))
            state[cid] = policy
            return inspect(cid)

        return state, updates, inspect, update

    @unittest.skipUnless(os.name == "posix", "requires POSIX deployment lifecycle; mandatory on Linux")
    def test_mixed_deploy_recreates_container_preserves_mounts_and_rebinds_identity(self):
        plan = self.plan()
        sources = {
            "agent_path": agent("2.37"),
            "executor_path": b"updated = True\n",
        }
        mounts = self._mounts(self.old_container)
        _state, updates, inspect, update = self._policy_state(mounts)

        with mock.patch.object(DEPLOY, "snapshot_docker_mounts", return_value={"agent": DEPLOY.docker_mount_fingerprint(mounts)}), mock.patch.object(
            DEPLOY, "resolve_compose_container", return_value=self.new_container
        ), mock.patch.object(DEPLOY, "_docker_inspect_identity", side_effect=inspect), mock.patch.object(
            DEPLOY, "docker_update_restart_policy", side_effect=update
        ), mock.patch.object(DEPLOY, "lifecycle") as lifecycle, mock.patch.object(DEPLOY, "check_health") as health, mock.patch.object(
            DEPLOY, "check_production_readiness"
        ) as ready:
            backup = DEPLOY.install(self.config, plan, sources, config_path=str(self.config_path))

        self.assertTrue(backup.is_dir())
        self.assertEqual(
            [c.args[1] for c in lifecycle.call_args_list],
            ["stop_commands", "start_commands"],
        )
        # Temporary disable during quiescence; restore unless-stopped after start/rebind.
        self.assertIn((self.old_container, "no"), updates)
        self.assertIn((self.new_container, "unless-stopped"), updates)
        self.assertEqual(_state[self.new_container], "unless-stopped")
        health.assert_called_once_with(self.config, plan["target"])
        ready.assert_called_once()
        self.assertEqual(self.config["process_identity"]["agent"]["container_id"], self.new_container)
        self.assertEqual(self.config["quiescence_targets"][0]["id"], self.new_container)
        persisted = json.loads(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(persisted["process_identity"]["agent"]["container_id"], self.new_container)
        self.assertEqual(Path(self.config["agent_path"]).read_bytes(), sources["agent_path"])
        self.assertFalse(DEPLOY.pending_path(self.config).exists())

    @unittest.skipUnless(os.name == "posix", "requires POSIX deployment lifecycle; mandatory on Linux")
    def test_recovery_restart_rebinds_docker_identity_before_pending_clear(self):
        """Codex P2: failure after stop but before candidate start must rebind on recovery."""
        plan = self.plan()
        sources = {"agent_path": agent("2.37"), "executor_path": b"updated = True\n"}
        mounts = self._mounts(self.old_container)
        original = DEPLOY.installed_sources(self.config)
        _state, updates, inspect, update = self._policy_state(mounts)

        def boom(*_a, **_k):
            raise RuntimeError("backup_failed")

        with mock.patch.object(
            DEPLOY, "snapshot_docker_mounts", return_value={"agent": DEPLOY.docker_mount_fingerprint(mounts)}
        ), mock.patch.object(DEPLOY, "deployment_database_backup", side_effect=boom), mock.patch.object(
            DEPLOY, "resolve_compose_container", return_value=self.new_container
        ), mock.patch.object(DEPLOY, "_docker_inspect_identity", side_effect=inspect), mock.patch.object(
            DEPLOY, "docker_update_restart_policy", side_effect=update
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
        self.assertIn((self.old_container, "no"), updates)
        self.assertEqual(_state[self.new_container], "unless-stopped")

    @unittest.skipUnless(os.name == "posix", "requires POSIX deployment lifecycle; mandatory on Linux")
    def test_rollback_path_still_fail_closed_after_candidate_start(self):
        plan = self.plan()
        sources = {"agent_path": agent("2.37"), "executor_path": b"updated = True\n"}
        mounts = self._mounts(self.old_container)
        _state, updates, inspect, update = self._policy_state(mounts)
        with mock.patch.object(
            DEPLOY, "snapshot_docker_mounts", return_value={"agent": DEPLOY.docker_mount_fingerprint(mounts)}
        ), mock.patch.object(DEPLOY, "resolve_compose_container", return_value=self.new_container), mock.patch.object(
            DEPLOY, "_docker_inspect_identity", side_effect=inspect
        ), mock.patch.object(DEPLOY, "docker_update_restart_policy", side_effect=update), mock.patch.object(
            DEPLOY, "lifecycle"
        ), mock.patch.object(DEPLOY, "check_health"), mock.patch.object(
            DEPLOY, "check_production_readiness", side_effect=RuntimeError("Production readiness NO_GO")
        ):
            with self.assertRaisesRegex(RuntimeError, "database compatibility|rollback incomplete"):
                DEPLOY.install(self.config, plan, sources, config_path=str(self.config_path))
        self.assertEqual(DEPLOY.installed_sources(self.config), sources)
        self.assertTrue(DEPLOY.pending_path(self.config).exists())
        self.assertIn((self.old_container, "no"), updates)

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

    @unittest.skipUnless(os.name == "posix", "requires POSIX production configuration paths; mandatory on Linux")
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

    def test_discover_requires_production_unless_stopped(self):
        mounts = [{"Type": "bind", "Source": "/opt/infraops-ai", "Destination": "/opt/infraops-ai", "RW": True}]

        def runner(argv, **_kw):
            if argv[:3] == ["/usr/bin/docker", "inspect", "--type"]:
                raw = (
                    f"{self.old_container}|running|111|no|agent|infraops-ai|"
                    + json.dumps(mounts)
                )
                return raw.encode()
            raise AssertionError(argv)

        with self.assertRaisesRegex(ValueError, "docker_restart_policy_must_be_unless_stopped"):
            DEPLOY.discover_production_host_facts(run_cmd=runner)

    def test_observe_quiescence_steady_state_and_stopped_policies(self):
        self._quiescence_patcher.stop()
        calls = {"policy": "unless-stopped", "status": "running", "pid": "111"}

        def fake_run(argv, **_kw):
            if argv[:2] == ["/usr/bin/docker", "inspect"]:
                raw = f"{self.old_container}|{calls['status']}|{calls['pid']}|{calls['policy']}"
                return raw.encode()
            if argv[:2] == ["/usr/bin/systemctl", "show"]:
                if calls["status"] == "exited":
                    return (
                        b"Id=infraops-executor-v24.service\nLoadState=loaded\n"
                        b"ActiveState=inactive\nSubState=dead\nMainPID=0\nControlPID=0\n"
                    )
                return (
                    b"Id=infraops-executor-v24.service\nLoadState=loaded\n"
                    b"ActiveState=active\nSubState=running\nMainPID=1\nControlPID=0\n"
                )
            raise AssertionError(argv)

        with mock.patch.object(DEPLOY, "run", side_effect=fake_run):
            DEPLOY.observe_quiescence(self.config, stopped=False)
            calls["policy"] = "no"
            with self.assertRaisesRegex(RuntimeError, "Docker restart policy unsafe"):
                DEPLOY.observe_quiescence(self.config, stopped=False)
            calls["status"] = "exited"
            calls["pid"] = "0"
            DEPLOY.observe_quiescence(self.config, stopped=True)
            calls["policy"] = "unless-stopped"
            with self.assertRaisesRegex(RuntimeError, "Docker restart policy unsafe"):
                DEPLOY.observe_quiescence(self.config, stopped=True)

    def test_disable_and_restore_restart_policy_helpers(self):
        state = {self.old_container: "unless-stopped"}

        def inspect(cid):
            return {
                "container_id": cid,
                "status": "running",
                "pid": 1,
                "restart_policy": state[cid],
                "compose_service": "agent",
                "compose_project": "infraops-ai",
                "mounts": [],
            }

        def update(cid, policy, **_kw):
            state[cid] = policy
            return inspect(cid)

        with mock.patch.object(DEPLOY, "_docker_inspect_identity", side_effect=inspect), mock.patch.object(
            DEPLOY, "docker_update_restart_policy", side_effect=update
        ):
            DEPLOY.disable_docker_restarts_for_quiescence(self.config)
            self.assertEqual(state[self.old_container], "no")
            DEPLOY.restore_docker_permanent_restart_policies(self.config)
            self.assertEqual(state[self.old_container], "unless-stopped")

    def test_actionable_process_identity_errors(self):
        with self.assertRaisesRegex(ValueError, "Docker Compose agent \\+ infraops-executor-v24"):
            DEPLOY.validate_process_identity({})
        with self.assertRaisesRegex(ValueError, "exact 64-hex Docker Id"):
            DEPLOY.validate_process_identity_entry(
                "agent",
                {"kind": "docker", "container_id": "short", "compose_service": "agent"},
            )

    def test_docs_and_constants_preserve_unless_stopped(self):
        self.assertEqual(DEPLOY.DOCKER_PERMANENT_RESTART_POLICY, "unless-stopped")
        self.assertEqual(DEPLOY.DOCKER_QUIESCENT_RESTART_POLICY, "no")
        docs = (ROOT / "docs" / "lifecycle-quiescence.md").read_text(encoding="utf-8")
        self.assertIn("unless-stopped", docs)
        self.assertIn("docker update --restart=no", docs)
        self.assertIn("NUC reboot", docs)
        src = (ROOT / "scripts" / "deploy.py").read_text(encoding="utf-8")
        self.assertIn("disable_docker_restarts_for_quiescence", src)
        self.assertIn("restore_docker_permanent_restart_policies", src)

    def test_enrolled_ids_include_extra_quiescence_docker_targets(self):
        extra = "c" * 64
        self.config["quiescence_targets"].append({"kind": "docker", "id": extra})
        ids = DEPLOY.enrolled_docker_container_ids(self.config)
        self.assertEqual(ids, [self.old_container, extra])

    def test_reconcile_interrupted_deploy_restores_unless_stopped(self):
        """Codex P1: auto_recovered must restore permanent restart before clearing pending."""
        plan = self.plan()
        marker = DEPLOY.pending_path(self.config)
        original = {
            key: DEPLOY.digest(value) for key, value in DEPLOY.installed_sources(self.config).items()
        }
        marker.write_text(
            json.dumps(
                {
                    "schema": 1,
                    "commit": plan["commit"],
                    "backup": str(self.base / "backup"),
                    "original_hashes": original,
                    "candidate_hashes": original,
                }
            ),
            encoding="utf-8",
        )
        marker.chmod(0o600)
        state = {self.old_container: "no"}

        def inspect(cid):
            return {
                "container_id": cid,
                "status": "exited",
                "pid": 0,
                "restart_policy": state[cid],
                "compose_service": "agent",
                "compose_project": "infraops-ai",
                "mounts": [],
            }

        def update(cid, policy, **_kw):
            state[cid] = policy
            return inspect(cid)

        with mock.patch.object(DEPLOY, "_docker_inspect_identity", side_effect=inspect), mock.patch.object(
            DEPLOY, "docker_update_restart_policy", side_effect=update
        ):
            report = DEPLOY.reconcile_interrupted_deploy(self.config)

        self.assertEqual(report["status"], "auto_recovered")
        self.assertEqual(report["docker_restart_policies_restored"], [self.old_container])
        self.assertEqual(state[self.old_container], "unless-stopped")
        self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
