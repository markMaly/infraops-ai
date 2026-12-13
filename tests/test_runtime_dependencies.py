import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import runtime_dependencies as deps


LOCK = b"cryptography==51.0.1\nparamiko==5.1.0\ndnspython==2.9.2\n"
IMAGE = "sha256:" + "a" * 64
CID = "b" * 64


class RuntimeDependencyTests(unittest.TestCase):
    def config(self, path):
        return {
            "agent_path": str(path / "app.py"),
            "command_cwd": str(path),
            "process_identity": {"agent": {"kind": "docker", "container_id": CID,
                                           "compose_project": "infraops-ai", "compose_service": "agent"}},
            "start_commands": [
                ["systemctl", "start", "infraops-executor-v24.service"],
                [deps.DOCKER, "compose", "-f", "compose.yaml", "up", "-d",
                 "--build", "--force-recreate", "--no-deps", "agent"],
            ],
        }

    def runner(self, path, calls, fail=None):
        def run(argv, **kwargs):
            calls.append(argv)
            if "config" in argv:
                return json.dumps({"name": "infraops-ai", "services": {
                    "agent": {"build": {"context": str(path), "dockerfile": "Dockerfile"}}
                }}).encode()
            if "inspect" in argv:
                return (IMAGE if "{{.Image}}" in argv else "infraops-ai-agent").encode()
            if "exec" in argv:
                return (b"%d\n" % deps.AGENT_RUNTIME_UID)
            if "build" in argv:
                iid = Path(argv[argv.index("--iidfile") + 1])
                context = Path(argv[-1])
                self.assertEqual(set(p.name for p in context.iterdir()),
                                 {"Dockerfile", "requirements.txt", "app.py"})
                self.assertEqual((context / "requirements.txt").read_bytes(), LOCK)
                self.assertIn("pip install", (context / "Dockerfile").read_text())
                for name in ("Dockerfile", "requirements.txt", "app.py"):
                    mode = (context / name).stat().st_mode & 0o777
                    self.assertEqual(mode, 0o644, name)
                iid.write_text(IMAGE)
            if "run" in argv:
                self.assertIn("--network", argv)
                self.assertIn("none", argv)
                self.assertIn("--read-only", argv)
                self.assertIn("--tmpfs", argv)
                self.assertNotIn("-v", argv)
                self.assertNotIn("--env-file", argv)
                if fail:
                    raise subprocess.CalledProcessError(1, argv)
            return b""
        return run

    def test_exact_candidate_build_smoke_before_start(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(deps.LEGACY_DOCKERFILE)
            calls = []
            run = self.runner(root, calls)
            cfg = self.config(root)
            candidate = b"print('candidate')"
            prepared = deps.prepare_agent(cfg, {}, {"agent_path": candidate}, root, LOCK, run=run)
            self.assertEqual(prepared.agent_sha256, hashlib.sha256(candidate).hexdigest())
            self.assertEqual(prepared.image_id, IMAGE)
            self.assertFalse(any("up" in cmd or "stop" in cmd or "tag" in cmd for cmd in calls))
            smoke = next(cmd for cmd in calls if "run" in cmd and "-c" in cmd)
            self.assertIn("sqlite3", " ".join(str(part) for part in smoke))
            deps.start_prepared_agent(cfg, prepared, run=run)
            self.assertIn("--no-build", calls[-1])
            self.assertNotIn("--build", calls[-1])
            self.assertIn("--pull", calls[-1])
            deps.verify_started_image(CID, prepared, run=run)

    def test_prepare_under_service_umask_keeps_smoke_readable(self):
        previous = os.umask(0o077)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "Dockerfile").write_text(deps.LEGACY_DOCKERFILE)
                calls = []
                prepared = deps.prepare_agent(
                    self.config(root), {}, {"agent_path": b"print(1)\n"}, root, LOCK,
                    run=self.runner(root, calls),
                )
                context = root / "runtime-image"
                for name in ("Dockerfile", "requirements.txt", "app.py"):
                    info = (context / name).stat()
                    self.assertEqual(stat.S_IMODE(info.st_mode), 0o644)
                self.assertEqual(prepared.image_id, IMAGE)
        finally:
            os.umask(previous)

    def test_missing_dependency_aborts_before_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_text(deps.LEGACY_DOCKERFILE)
            calls = []
            with self.assertRaisesRegex(deps.RuntimeDependencyError, "docker_import_smoke_test"):
                deps.prepare_agent(self.config(root), {}, {"agent_path": b"pass"},
                                   root, LOCK, run=self.runner(root, calls, fail=True))
            self.assertFalse(any("up" in cmd or "stop" in cmd or "tag" in cmd for cmd in calls))

    def test_lock_rejects_unpinned_or_direct_url(self):
        for lock in (b"cryptography>=1", LOCK + b"\n--index-url https://example.com", b"cryptography==1"):
            with self.subTest(lock=lock):
                with self.assertRaises(deps.RuntimeDependencyError):
                    deps.validate_lock(lock)

    def test_healthy_host_does_not_run_apt(self):
        with patch.object(deps, "missing_host_packages", return_value=[]):
            def forbidden(*args, **kwargs):
                self.fail("APT must not run when dependencies are available")
            self.assertEqual(deps.ensure_host_dependencies(run=forbidden), [])

    def test_started_image_mismatch_rejected(self):
        p = deps.PreparedAgent(IMAGE, "infraops-ai-agent", (), "0" * 64)
        with self.assertRaisesRegex(deps.RuntimeDependencyError, "docker_started_image_mismatch"):
            deps.verify_started_image(CID, p, run=lambda *a, **k: b"sha256:" + b"c" * 64)

    def test_restore_runtime_configs_replaces_and_removes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup = root / "backup"
            backup.mkdir()
            kept = root / "agent.env"
            created = root / "compose.infraops-runtime.json"
            kept.write_text("OLD=1\n")
            (backup / "runtime-config-0.bak").write_bytes(b"OLD=1\n")
            created.write_text("NEW=1\n")
            writes = []

            def atomic_write(path, data, metadata=None):
                Path(path).write_bytes(data)
                writes.append(Path(path))

            calls = []
            result = deps.restore_runtime_configs(
                backup, [str(kept), str(created)],
                run=lambda argv, **kwargs: calls.append(argv) or b"",
                atomic_write=atomic_write,
            )
            self.assertEqual(result["restored"], [str(kept)])
            self.assertEqual(result["removed"], [str(created)])
            self.assertFalse(created.exists())
            self.assertEqual(kept.read_bytes(), b"OLD=1\n")
            self.assertFalse(any("daemon-reload" in " ".join(map(str, cmd)) for cmd in calls))
