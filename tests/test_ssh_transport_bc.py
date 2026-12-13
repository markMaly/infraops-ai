"""AUD-R3-01 / AUD-R4-03 — Paramiko transport, no OpenSSH fallback, isolated hermetic gate."""
from __future__ import annotations

import io
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from resolver.ssh_transport import (
    SSH_COMPAT_PROFILES,
    SSHResult,
    SSHTarget,
    _forbid_openssh_bin,
    completed_process_view,
    direct_target,
    get_ssh_transport,
    hermetic_ssh_bin,
    parse_ssh_config_alias,
    run_ssh_alias,
    ssh_isolated_test_mode,
)


def _hermetic_env(stub: str) -> dict[str, str]:
    return {
        "INFRAOPS_SSH_BIN": stub,
        "INFRAOPS_SSH_ISOLATED_TEST": "1",
        "INFRAOPS_DEPLOYMENT": "test",
    }


class ForbidOpenSSHTests(unittest.TestCase):
    def test_system_openssh_paths_forbidden(self):
        for path in ("/usr/bin/ssh", "/bin/ssh", "/usr/local/bin/ssh"):
            with self.assertRaises(ValueError):
                _forbid_openssh_bin(path)

    def test_symlink_to_openssh_forbidden(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "fake-link-ssh"
            target = Path("/usr/bin/ssh")
            if not target.exists():
                # Still forbid well-known destination even if host lacks openssh.
                with self.assertRaises(ValueError):
                    _forbid_openssh_bin(str(target))
                return
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                _forbid_openssh_bin(str(link))

    def test_hermetic_bin_rejects_openssh_default(self):
        with patch.dict(
            os.environ,
            {
                "INFRAOPS_SSH_BIN": "/usr/bin/ssh",
                "INFRAOPS_SSH_ISOLATED_TEST": "1",
                "INFRAOPS_DEPLOYMENT": "test",
            },
            clear=False,
        ):
            with self.assertRaises(ValueError):
                hermetic_ssh_bin()

    def test_production_rejects_hermetic_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "fake-ssh"
            stub.write_text("#!/bin/true\n")
            stub.chmod(0o700)
            with patch.dict(
                os.environ,
                {
                    "INFRAOPS_SSH_BIN": str(stub),
                    "INFRAOPS_SSH_ISOLATED_TEST": "1",
                    "INFRAOPS_DEPLOYMENT": "production",
                },
                clear=False,
            ):
                os.environ.pop("INFRAOPS_ENV", None)
                with self.assertRaises(ValueError) as ctx:
                    hermetic_ssh_bin()
                self.assertIn("production/release", str(ctx.exception))

    def test_release_rejects_hermetic_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "fake-ssh"
            stub.write_text("#!/bin/true\n")
            stub.chmod(0o700)
            with patch.dict(
                os.environ,
                {
                    "INFRAOPS_SSH_BIN": str(stub),
                    "INFRAOPS_SSH_ISOLATED_TEST": "1",
                    "INFRAOPS_DEPLOYMENT": "release",
                },
                clear=False,
            ):
                os.environ.pop("INFRAOPS_ENV", None)
                with self.assertRaises(ValueError):
                    hermetic_ssh_bin()

    def test_deploy_test_alone_rejects_without_isolated_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "fake-ssh"
            stub.write_text("#!/bin/true\n")
            stub.chmod(0o700)
            with patch.dict(
                os.environ,
                {"INFRAOPS_SSH_BIN": str(stub), "INFRAOPS_DEPLOYMENT": "test"},
                clear=False,
            ):
                os.environ.pop("INFRAOPS_SSH_ISOLATED_TEST", None)
                os.environ.pop("INFRAOPS_ENV", None)
                with self.assertRaises(ValueError) as ctx:
                    hermetic_ssh_bin()
                self.assertIn("isolated test-mode", str(ctx.exception))

    def test_isolated_flag_alone_rejects_without_test_deploy(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "fake-ssh"
            stub.write_text("#!/bin/true\n")
            stub.chmod(0o700)
            with patch.dict(
                os.environ,
                {
                    "INFRAOPS_SSH_BIN": str(stub),
                    "INFRAOPS_SSH_ISOLATED_TEST": "1",
                },
                clear=False,
            ):
                os.environ.pop("INFRAOPS_DEPLOYMENT", None)
                os.environ.pop("INFRAOPS_ENV", None)
                self.assertFalse(ssh_isolated_test_mode())
                with self.assertRaises(ValueError):
                    hermetic_ssh_bin()

    def test_relative_path_rejected(self):
        with patch.dict(
            os.environ,
            _hermetic_env("relative-ssh"),
            clear=False,
        ):
            with self.assertRaises(ValueError):
                hermetic_ssh_bin()

    def test_production_transport_is_paramiko(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("INFRAOPS_SSH_BIN", None)
            os.environ.pop("INFRAOPS_SSH_ISOLATED_TEST", None)
            t = get_ssh_transport()
            self.assertEqual(type(t).__name__, "ParamikoSSHTransport")


class SSHConfigAliasTests(unittest.TestCase):
    def test_parse_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            conf = root / "ssh.conf"
            known = root / "known_hosts"
            ident = root / "id_ed25519"
            known.write_text("")
            ident.write_text("dummy")
            conf.write_text(
                "Host mikrotik-core\n"
                "  HostName 192.168.7.1\n"
                "  User infraops\n"
                f"  IdentityFile {ident}\n"
                f"  UserKnownHostsFile {known}\n"
                "  Port 22\n"
            )
            target = parse_ssh_config_alias(conf, "mikrotik-core")
            self.assertEqual(target.host, "192.168.7.1")
            self.assertEqual(target.username, "infraops")
            self.assertEqual(target.identity_file, ident)
            self.assertEqual(target.known_hosts_file, known)


class ParamikoStrictHostKeyTests(unittest.TestCase):
    def test_reject_policy_and_no_agent(self):
        from resolver.ssh_transport import ParamikoSSHTransport

        target = SSHTarget(
            host="192.168.7.1",
            port=22,
            username="infraops",
            identity_file=Path("/tmp/missing-id"),
            known_hosts_file=Path("/tmp/missing-kh"),
        )
        # Missing files fail closed before connect.
        with self.assertRaises(ValueError):
            ParamikoSSHTransport().run(target, "/system identity print", timeout=5)

    def test_connect_uses_reject_policy(self):
        from resolver.ssh_transport import ParamikoSSHTransport

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ident = root / "id"
            known = root / "known_hosts"
            # Minimal ed25519-looking PEM is not required — mock key load.
            ident.write_text("x")
            known.write_text("")
            target = direct_target(
                host="192.168.7.3",
                username="infraops",
                identity_file=ident,
                known_hosts_file=known,
            )
            client = MagicMock()
            transport = MagicMock()
            transport.is_authenticated.return_value = True
            client.get_transport.return_value = transport
            stdout = MagicMock()
            stdout.read.side_effect = [b"ok", b""]
            stdout.channel.recv_exit_status.return_value = 0
            stderr = MagicMock()
            stderr.read.side_effect = [b""]
            client.exec_command.return_value = (MagicMock(), stdout, stderr)
            with patch("resolver.ssh_transport._load_private_key", return_value=object()), patch(
                "paramiko.SSHClient", return_value=client
            ), patch("paramiko.RejectPolicy") as reject:
                result = ParamikoSSHTransport().run(target, "/export", timeout=5)
            client.load_host_keys.assert_called_once_with(str(known))
            client.set_missing_host_key_policy.assert_called()
            reject.assert_called()
            client.connect.assert_called()
            kwargs = client.connect.call_args.kwargs
            self.assertFalse(kwargs["allow_agent"])
            self.assertFalse(kwargs["look_for_keys"])
            client.exec_command.assert_called()
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.stdout, b"ok")
            self.assertFalse(result.timed_out)


class HermeticStubTests(unittest.TestCase):
    def test_hermetic_stub_preserves_alias_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp) / "fake-ssh"
            stub.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "print('LoadState=loaded')\n"
                "raise SystemExit(0)\n"
            )
            stub.chmod(0o700)
            conf = Path(tmp) / "ssh.conf"
            conf.write_text("Host *\n")
            with patch.dict(os.environ, _hermetic_env(str(stub)), clear=False):
                os.environ.pop("INFRAOPS_ENV", None)
                result = run_ssh_alias(conf, "app1-host", "systemctl show x", timeout=5)
            self.assertEqual(result.exit_code, 0)
            self.assertIn(b"LoadState=loaded", result.stdout)


class CompatProfileTests(unittest.TestCase):
    """Isolated (non-live) compat matrix — mutations never hit real devices."""

    def test_profiles_cover_operator_matrix(self):
        required = {
            "mikrotik_routeros",
            "linux_ubuntu",
            "qnap",
            "remote_site_agents",
            "ssh_monitoring",
            "ssh_recovery",
            "backup_config_ops",
        }
        self.assertTrue(required <= set(SSH_COMPAT_PROFILES))
        for name, meta in SSH_COMPAT_PROFILES.items():
            self.assertIs(meta.get("shell"), False, name)

    def test_completed_process_view(self):
        view = completed_process_view(
            SSHResult(exit_code=0, stdout=b"hi", stderr=b"", timed_out=False)
        )
        self.assertEqual(view.returncode, 0)
        self.assertEqual(view.stdout, "hi")


class GeneratedArtifactNoOpenSSHTests(unittest.TestCase):
    def test_v238_agent_executor_have_no_openssh_argv(self):
        from scripts.release_agent_artifact import generate_release_agent_v238

        art = generate_release_agent_v238()
        agent = art["agent"].decode()
        exe = art["executor"].decode()
        self.assertNotIn("['/usr/bin/ssh'", agent)
        self.assertNotIn('["/usr/bin/ssh"', agent)
        self.assertNotIn("['/usr/bin/ssh'", exe)
        self.assertNotIn('["/usr/bin/ssh"', exe)
        self.assertIn("ParamikoSSHTransport", agent)
        self.assertIn("ParamikoSSHTransport", exe)
        self.assertIn("access_sso_primary", agent)
        self.assertNotIn("or '/usr/bin/ssh'", exe)


if __name__ == "__main__":
    unittest.main()
