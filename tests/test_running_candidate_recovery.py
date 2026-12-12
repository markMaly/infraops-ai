import os
from pathlib import Path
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

    def test_env_merge_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "target"
            path.write_text("unchanged")
            link = Path(temp) / "runtime.env"
            link.symlink_to(path)
            with self.assertRaisesRegex(deps.RuntimeDependencyError, "runtime_env_untrusted"):
                deps._merge_env(link, {"INFRAOPS_OPERATING_MODE": "shadow"}, deploy.atomic_write)
            self.assertEqual(path.read_text(), "unchanged")
