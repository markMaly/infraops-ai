#!/usr/bin/env python3
"""Standalone MikroTik backup CLI: artifacts, exit codes, no app.py import."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
CLI = SCRIPTS / "mikrotik_daily_backup.py"
WRAPPER = SCRIPTS / "run_mikrotik_daily_backup.sh"
INSTALLER = SCRIPTS / "install_mikrotik_backup_unit.py"
SERVICE = ROOT / "deploy/systemd/infraops-mikrotik-backup.service"
DROPIN = ROOT / "deploy/systemd/infraops-backup-v27.service.d/override.conf"


def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BACKUP = load("mikrotik_daily_backup", CLI)
INSTALL = load("install_mikrotik_backup_unit", INSTALLER)

EXPORT = "/interface bridge\n/ip address\n"


class FakeSSH:
    def __init__(self, payloads: dict[str, SimpleNamespace] | None = None, delay: float = 0):
        self.payloads = payloads or {}
        self.calls: list[list[str]] = []
        self.delay = delay

    def __call__(self, ip: str, command: str, timeout: float):
        self.calls.append((ip, command, timeout))
        if self.delay:
            raise subprocess.TimeoutExpired(command, timeout)
        if ip in self.payloads:
            return self.payloads[ip]
        return SimpleNamespace(returncode=0, stdout=EXPORT, stderr="")


class MikrotikDailyBackupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.backup = self.root / "daily-backups"
        self.db = self.root / "history.db"
        self.devices = {
            "CCR2004-Core": "192.168.7.1",
            "CRS310-SERVEROVNA": "192.168.7.3",
            "CRS310-OBYVACKA": "192.168.7.4",
        }

    def test_creates_real_artifacts_and_audit(self):
        ssh = FakeSSH()
        results, code = BACKUP.run_backup(
            self.devices,
            backup_root=self.backup,
            database=self.db,
            fetch=ssh,
        )
        self.assertEqual(code, BACKUP.EXIT_OK)
        self.assertEqual(len(results), 3)
        self.assertEqual(len(ssh.calls), 3)
        for row in results:
            self.assertEqual(row["status"], "ok")
            path = self.backup / row["device"] / row["file"]
            self.assertTrue(path.is_file())
            self.assertGreater(path.stat().st_size, 0)
            self.assertEqual(path.read_text(), EXPORT)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o077, 0)
            self.assertEqual(row["sha256"], __import__("hashlib").sha256(path.read_bytes()).hexdigest())
            self.assertEqual(ssh.calls[results.index(row)][1], "/export terse")
        with sqlite3.connect(self.db) as db:
            op, payload = db.execute("select operation, result from audit").fetchone()
        self.assertEqual(op, "scheduled_backup")
        self.assertEqual(json.loads(payload)[0]["status"], "ok")

    def test_partial_failure_exit_1_keeps_good_artifact(self):
        ssh = FakeSSH(
            {
                "192.168.7.1": SimpleNamespace(returncode=0, stdout=EXPORT, stderr=""),
                "192.168.7.3": SimpleNamespace(returncode=1, stdout="", stderr="permission denied"),
                "192.168.7.4": SimpleNamespace(returncode=0, stdout=EXPORT, stderr=""),
            }
        )
        results, code = BACKUP.run_backup(
            self.devices,
            backup_root=self.backup,
            database=self.db,
            fetch=ssh,
        )
        self.assertEqual(code, BACKUP.EXIT_PARTIAL)
        statuses = {row["device"]: row["status"] for row in results}
        self.assertEqual(statuses["CCR2004-Core"], "ok")
        self.assertEqual(statuses["CRS310-SERVEROVNA"], "error")
        self.assertEqual(len(list(self.backup.rglob("*.rsc"))), 2)

    def test_empty_export_is_error_not_ok(self):
        ssh = FakeSSH({"192.168.7.1": SimpleNamespace(returncode=0, stdout="# comment only\n", stderr="")})
        results, code = BACKUP.run_backup(
            {"CCR2004-Core": "192.168.7.1"},
            backup_root=self.backup,
            fetch=ssh,
        )
        self.assertEqual(code, BACKUP.EXIT_PARTIAL)
        self.assertEqual(results[0]["status"], "error")
        self.assertEqual(list(self.backup.rglob("*.rsc")), [])

    def test_empty_device_map_exit_2(self):
        results, code = BACKUP.run_backup({}, backup_root=self.backup, fetch=FakeSSH())
        self.assertEqual(code, BACKUP.EXIT_EMPTY)
        self.assertEqual(results, [])

    def test_deadline_truncates_and_exit_3(self):
        clock = {"t": 0.0}

        def mono():
            return clock["t"]

        def slow(ip, command, timeout):
            clock["t"] += 10
            return SimpleNamespace(returncode=0, stdout=EXPORT, stderr="")

        results, code = BACKUP.run_backup(
            self.devices,
            backup_root=self.backup,
            fetch=slow,
            deadline_seconds=5,
            per_device_timeout=45,
            monotonic=mono,
        )
        self.assertEqual(code, BACKUP.EXIT_DEADLINE)
        self.assertTrue(any(row.get("error") == "deadline_exceeded" for row in results))
        self.assertEqual(sum(1 for row in results if row["status"] == "ok"), 1)

    def test_per_device_timeout_recorded(self):
        results, code = BACKUP.run_backup(
            {"CCR2004-Core": "192.168.7.1"},
            backup_root=self.backup,
            fetch=FakeSSH(delay=True),
        )
        self.assertEqual(code, BACKUP.EXIT_PARTIAL)
        self.assertTrue(results[0]["error"].startswith("timeout:"))

    def test_cli_stdin_invocation_matches_systemd_wrapper(self):
        helper = self.root / "fake-ssh"
        helper.write_text("#!/bin/sh\nprintf '%s\\n' '/interface bridge' '/ip address'\nexit 0\n", encoding="utf-8")
        helper.chmod(0o755)
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                "-",
                "--backup-root",
                str(self.backup),
                "--database",
                str(self.db),
                "--device",
                "CCR2004-Core=192.168.7.1",
                "--ssh-bin",
                str(helper),
                "--ssh-identity",
                str(helper),
                "--known-hosts",
                str(helper),
            ],
            input=CLI.read_text(encoding="utf-8"),
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = json.loads(proc.stdout)
        self.assertEqual(rows[0]["status"], "ok")
        written = self.backup / "CCR2004-Core" / rows[0]["file"]
        self.assertTrue(written.is_file())
        self.assertGreater(written.stat().st_size, 0)

    def test_subprocess_cli_writes_artifact_with_injected_ssh(self):
        helper = self.root / "fake-ssh"
        artifact_body = EXPORT
        helper.write_text(
            "#!/bin/sh\nprintf '%s\\n' '/interface bridge' '/ip address'\nexit 0\n",
            encoding="utf-8",
        )
        helper.chmod(0o755)
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(CLI),
                "--backup-root",
                str(self.backup),
                "--database",
                str(self.db),
                "--device",
                "CCR2004-Core=192.168.7.1",
                "--ssh-bin",
                str(helper),
                "--ssh-identity",
                str(helper),
                "--known-hosts",
                str(helper),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            cwd=str(self.root),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rows = json.loads(proc.stdout)
        self.assertEqual(rows[0]["status"], "ok")
        written = self.backup / "CCR2004-Core" / rows[0]["file"]
        self.assertEqual(written.read_text(), artifact_body)

    def test_does_not_import_app_even_if_on_pythonpath(self):
        evil = self.root / "app.py"
        evil.write_text("raise RuntimeError('app imported')\n", encoding="utf-8")
        helper = self.root / "fake-ssh"
        helper.write_text("#!/bin/sh\nprintf '%s\\n' '/ip address'\nexit 0\n", encoding="utf-8")
        helper.chmod(0o755)
        env = os.environ.copy()
        env["PYTHONPATH"] = str(self.root) + os.pathsep + env.get("PYTHONPATH", "")
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(CLI),
                "--backup-root",
                str(self.backup),
                "--no-audit",
                "--device",
                "CCR2004-Core=192.168.7.1",
                "--ssh-bin",
                str(helper),
                "--ssh-identity",
                str(helper),
                "--known-hosts",
                str(helper),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            env=env,
            cwd=str(self.root),
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertNotIn("app imported", proc.stderr)

    def test_source_never_imports_app_or_http_server(self):
        tree = ast.parse(CLI.read_text(encoding="utf-8"))
        imported = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.extend(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.append(node.module.split(".", 1)[0])
        self.assertNotIn("app", imported)
        self.assertNotIn("http", imported)

    def test_systemd_units_do_not_import_app(self):
        service = SERVICE.read_text(encoding="utf-8")
        dropin = DROPIN.read_text(encoding="utf-8")
        wrapper = WRAPPER.read_text(encoding="utf-8")
        starts = [
            line.split("=", 1)[1]
            for text in (service, dropin)
            for line in text.splitlines()
            if line.startswith("ExecStart=") and line != "ExecStart="
        ]
        self.assertTrue(starts)
        for cmd in starts:
            self.assertIn("run_mikrotik_daily_backup.sh", cmd)
            self.assertNotIn("import app", cmd)
        self.assertIn("docker exec -i", wrapper)
        self.assertIn("INFRAOPS_MIKROTIK_BACKUP_DEVICES", wrapper)
        self.assertNotIn("/usr/bin/ssh", wrapper)
        self.assertNotIn("import app", wrapper)

    def test_install_dry_run_and_apply_to_staging_dir(self):
        dest = self.root / "systemd"
        notes = INSTALL.install(
            repo=ROOT,
            systemd_dir=dest,
            apply=False,
            migrate_v27=True,
            daemon_reload=False,
        )
        self.assertTrue(any(line.startswith("dry-run") for line in notes))
        self.assertFalse(dest.exists())
        INSTALL.install(
            repo=ROOT,
            systemd_dir=dest,
            apply=True,
            migrate_v27=True,
            daemon_reload=False,
        )
        self.assertTrue((dest / "infraops-mikrotik-backup.service").is_file())
        self.assertTrue((dest / "infraops-mikrotik-backup.timer").is_file())
        self.assertTrue((dest / "infraops-backup-v27.service.d/override.conf").is_file())
        override = (dest / "infraops-backup-v27.service.d/override.conf").read_text(encoding="utf-8")
        self.assertIn("run_mikrotik_daily_backup.sh", override)
        exec_lines = [line for line in override.splitlines() if line.startswith("ExecStart=") and line != "ExecStart="]
        self.assertEqual(len(exec_lines), 1)
        self.assertNotIn("import app", exec_lines[0])

    def test_openssh_binary_rejected(self):
        with self.assertRaises(BACKUP.ConfigError):
            BACKUP.run_backup(
                {"CCR2004-Core": "192.168.7.1"},
                backup_root=self.backup,
                ssh_bin="/usr/bin/ssh",
            )

    def test_default_transport_is_paramiko(self):
        ident = self.root / "id_ed25519"
        hosts = self.root / "known_hosts"
        ident.write_text("placeholder-key\n", encoding="utf-8")
        hosts.write_text("192.168.7.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFake\n", encoding="utf-8")
        captured: dict = {}

        class Key:
            @staticmethod
            def from_private_key(stream):
                stream.read()
                return "key"

        class Chan:
            def recv_exit_status(self):
                return 0

        class Stream:
            channel = Chan()

            def __init__(self, data: bytes):
                self._data = data

            def read(self):
                return self._data

        class Client:
            def load_host_keys(self, path):
                captured["hosts"] = path

            def set_missing_host_key_policy(self, policy):
                captured["policy"] = policy.__class__.__name__

            def connect(self, **kwargs):
                captured["connect"] = kwargs

            def get_transport(self):
                return SimpleNamespace(is_authenticated=lambda: True)

            def exec_command(self, command, timeout=None):
                captured["command"] = command
                captured["timeout"] = timeout
                return SimpleNamespace(close=lambda: None), Stream(EXPORT.encode()), Stream(b"")

            def close(self):
                captured["closed"] = True

        class Reject:
            pass

        fake = SimpleNamespace(
            Ed25519Key=Key,
            RSAKey=Key,
            ECDSAKey=Key,
            SSHClient=Client,
            RejectPolicy=Reject,
            SSHException=Exception,
        )
        with mock.patch.dict(sys.modules, {"paramiko": fake}):
            results, code = BACKUP.run_backup(
                {"CCR2004-Core": "192.168.7.1"},
                backup_root=self.backup,
                identity=str(ident),
                known_hosts=str(hosts),
            )
        self.assertEqual(code, BACKUP.EXIT_OK, results)
        self.assertEqual(captured["command"], "/export terse")
        self.assertEqual(captured["policy"], "Reject")
        self.assertFalse(captured["connect"]["allow_agent"])
        self.assertFalse(captured["connect"]["look_for_keys"])
        self.assertTrue(captured["closed"])
        written = self.backup / "CCR2004-Core" / results[0]["file"]
        self.assertEqual(written.read_text(encoding="utf-8"), EXPORT)

    def test_wrapper_script_syntax(self):
        proc = subprocess.run(["/bin/bash", "-n", str(WRAPPER)], capture_output=True, text=True, timeout=8)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_invalid_device_flag_exit_4(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(CLI), "--device", "not-an-address", "--backup-root", str(self.backup)],
            capture_output=True,
            text=True,
            timeout=8,
        )
        self.assertEqual(proc.returncode, BACKUP.EXIT_CONFIG)


if __name__ == "__main__":
    unittest.main()
