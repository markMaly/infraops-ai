"""Deployed process identity binds executable, UID, artifact and generation."""
from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scripts.production_readiness as ready


class DeployedProcessIdentityTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "requires POSIX proc-style symlink semantics")
    def test_read_process_identity_includes_uid_and_cgroup(self):
        with tempfile.TemporaryDirectory() as folder:
            proc = Path(folder) / "proc" / "42"
            proc.mkdir(parents=True)
            (proc / "cmdline").write_bytes(b"/usr/bin/python3\x00/opt/app.py\x00")
            (proc / "exe").symlink_to("/usr/bin/python3")
            (proc / "status").write_text("Name:\tpython3\nUid:\t1000\t1000\t1000\t1000\n", encoding="utf-8")
            (proc / "cgroup").write_text("0::/system.slice/infraops-agent.service\n", encoding="utf-8")
            row = ready.read_process_identity(42, proc_root=Path(folder) / "proc")
            self.assertEqual(row["uid"], 1000)
            self.assertEqual(row["interpreter"], "/usr/bin/python3")
            self.assertIn("infraops-agent.service", row["cgroup"])

    def test_verify_requires_uid_artifact_and_generation(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            agent = base / "app.py"
            executor = base / "executor.py"
            agent.write_bytes(b"agent-body\n")
            executor.write_bytes(b"exec-body\n")
            agent_bytes = agent.read_bytes()
            exec_bytes = executor.read_bytes()
            agent_hash = hashlib.sha256(agent_bytes).hexdigest()
            exec_hash = hashlib.sha256(exec_bytes).hexdigest()
            agent_path, executor_path = str(agent), str(executor)
            if os.name == "nt":
                agent_path, executor_path = "/test-artifacts/app.py", "/test-artifacts/executor.py"
                contents = {Path(agent_path): agent_bytes, Path(executor_path): exec_bytes}
                read_bytes = patch.object(Path, "read_bytes", autospec=True, side_effect=contents.__getitem__)
                read_bytes.start()
                self.addCleanup(read_bytes.stop)
            specs = [
                {
                    "role": "agent",
                    "pid": 1,
                    "exe": "/usr/bin/python3",
                    "cmdline_argv": ["/usr/bin/python3", agent_path],
                    "uid": 0,
                    "cgroup_contains": "infraops",
                    "artifact_path": agent_path,
                    "artifact_sha256": agent_hash,
                    "deploy_generation": "gen-21",
                },
                {
                    "role": "executor",
                    "pid": 2,
                    "exe": "/usr/bin/python3",
                    "cmdline_argv": ["/usr/bin/python3", executor_path],
                    "uid": 0,
                    "cgroup_contains": "infraops",
                    "artifact_path": executor_path,
                    "artifact_sha256": exec_hash,
                    "deploy_generation": "gen-21",
                },
            ]

            def reader(pid):
                for spec in specs:
                    if spec["pid"] == pid:
                        return {
                            "pid": pid,
                            "exe": spec["exe"],
                            "interpreter": spec["exe"],
                            "uid": 0,
                            "cgroup": "0::/system.slice/infraops.service",
                            "cmdline_exact": "\x00".join(spec["cmdline_argv"]).encode(),
                            "cmdline": " ".join(spec["cmdline_argv"]),
                        }
                raise ValueError("missing")

            ok = ready.verify_running_process_identity(
                process_specs=specs,
                identity_reader=reader,
                expected_deploy_generation="gen-21",
            )
            self.assertTrue(ok["identity_beyond_cmdline"])

            bad = list(specs)
            bad[0] = {**specs[0], "uid": 1}
            with self.assertRaisesRegex(ValueError, "uid_mismatch"):
                ready.verify_running_process_identity(
                    process_specs=bad,
                    identity_reader=reader,
                    expected_deploy_generation="gen-21",
                )

            with self.assertRaisesRegex(ValueError, "deploy_generation_mismatch"):
                ready.verify_running_process_identity(
                    process_specs=specs,
                    identity_reader=reader,
                    expected_deploy_generation="other",
                )

            bad = list(specs)
            bad[0] = {**specs[0], "artifact_sha256": "0" * 64}
            with self.assertRaisesRegex(ValueError, "artifact_digest_mismatch"):
                ready.verify_running_process_identity(
                    process_specs=bad,
                    identity_reader=reader,
                    expected_deploy_generation="gen-21",
                )


if __name__ == "__main__":
    unittest.main()
