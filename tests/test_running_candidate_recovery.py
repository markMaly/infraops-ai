import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import deploy, production_readiness as readiness, runtime_dependencies as deps


class RecoveryBoundaryTests(unittest.TestCase):
    def test_finalize_requires_explicit_freeze_lift(self):
        with patch.dict(os.environ, {"INFRAOPS_ALLOW_PRODUCTION_DEPLOY": "0"}):
            with self.assertRaisesRegex(PermissionError, "finalization_requires_freeze_lift"):
                deploy.finalize_running_candidate(Path("/unused"), {}, authorization=None,
                    signers=None, production_config=None, commit="a" * 40)

    def test_finalize_rejects_non_sha(self):
        with patch.dict(os.environ, {"INFRAOPS_ALLOW_PRODUCTION_DEPLOY": "1"}):
            with self.assertRaisesRegex(ValueError, "finalization_commit_invalid"):
                deploy.finalize_running_candidate(Path("/unused"), {}, authorization=None,
                    signers=None, production_config=None, commit="main")

    def test_namespace_rejects_unrelated_pid_path(self):
        spec = {"role": "agent", "kind": "docker", "pid": 42, "exe": "/usr/bin/python3",
                "cmdline_exact": b"python\x00app.py", "namespace_artifact_path": "/proc/43/root/app/app.py",
                "namespace_artifact_sha256": "a" * 64}
        reader = lambda pid: {"exe": "/usr/bin/python3", "cmdline_exact": b"python\x00app.py"}
        with self.assertRaisesRegex(ValueError, "namespace_artifact_path_invalid"):
            readiness.verify_running_process_identity(process_specs=[spec], identity_reader=reader)

    def test_namespace_rejects_wrong_script(self):
        spec = {"role": "agent", "kind": "docker", "pid": 42, "exe": "/usr/bin/python3",
                "cmdline_exact": b"python\x00other.py", "namespace_artifact_path": "/proc/42/root/app/app.py",
                "namespace_artifact_sha256": "a" * 64}
        reader = lambda pid: {"exe": "/usr/bin/python3", "cmdline_exact": b"python\x00other.py"}
        with self.assertRaisesRegex(ValueError, "namespace_artifact_not_on_cmdline"):
            readiness.verify_running_process_identity(process_specs=[spec], identity_reader=reader)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux deployment symlink security")
    def test_env_merge_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "target"
            path.write_text("unchanged")
            link = Path(temp) / "runtime.env"
            link.symlink_to(path)
            with self.assertRaisesRegex(deps.RuntimeDependencyError, "runtime_env_untrusted"):
                deps._merge_env(link, {"INFRAOPS_OPERATING_MODE": "shadow"}, deploy.atomic_write)
            self.assertEqual(path.read_text(), "unchanged")

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux boot ID and deployment filesystem")
    def test_apply_lock_writes_boot_owned_marker(self):
        with tempfile.TemporaryDirectory() as temp:
            config = {"state_path": str(Path(temp) / "state.json")}
            lock = deploy.ApplyLock(config)
            with lock:
                owner = deploy.apply_lock_owner_path(lock.path)
                self.assertTrue(owner.is_file())
                payload = json.loads(owner.read_text())
                self.assertEqual(payload["schema"], 1)
                self.assertEqual(payload["pid"], os.getpid())
                self.assertEqual(payload["boot_id"], deploy.read_boot_id())
                self.assertTrue(deploy.apply_lock_owner_alive(lock.path))
            self.assertFalse(lock.path.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux boot ID and deployment filesystem")
    def test_reconcile_never_deletes_active_apply_lock(self):
        with tempfile.TemporaryDirectory() as temp:
            config = {
                "state_path": str(Path(temp) / "state.json"),
                "agent_path": str(Path(temp) / "app.py"),
                "executor_path": str(Path(temp) / "executor.py"),
            }
            Path(config["agent_path"]).write_text("VERSION='2.37'\n")
            Path(config["executor_path"]).write_text("ok\n")
            held = deploy.ApplyLock(config)
            with held:
                with self.assertRaisesRegex(RuntimeError, "apply lock held"):
                    deploy.reconcile_interrupted_deploy(config)
                self.assertTrue(held.path.exists())
                self.assertTrue(deploy.apply_lock_owner_path(held.path).exists())

    def test_install_diagnostic_is_secret_free(self):
        row = deploy.install_diagnostic(
            transaction_id="abc",
            phase="install",
            code="deployment_failed",
            component="deploy.install",
            message="Authorization: Bearer SUPERSECRETTOKENVALUE123456 and /run/secrets/openai",
            stopped=True,
            startup_attempted=True,
            rollback="incomplete",
            pending=True,
            operator_action="manual_reconciliation_required",
        )
        self.assertEqual(row["schema"], 1)
        self.assertNotIn("SUPERSECRETTOKENVALUE123456", row["message"])
        self.assertIn("/run/secrets/<redacted>", row["message"])
        self.assertTrue(row["pending"])
        self.assertEqual(row["operator_action"], "manual_reconciliation_required")
