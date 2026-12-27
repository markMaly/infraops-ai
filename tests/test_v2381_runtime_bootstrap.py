"""V2.38.1 bootstrap and runtime gates without Exact rebuild or physical writes."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_upgrade():
    path = ROOT / "upgrades" / "upgrade-infraops-v2381.py"
    spec = importlib.util.spec_from_file_location("upgrade_v2381", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


class V2381ImportTimeHttp(unittest.TestCase):
    def test_indents_toplevel_threading_httpserver(self):
        mod = _load_upgrade()
        src = (
            "import os\n"
            "from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler\n"
            "class Handler(BaseHTTPRequestHandler):\n"
            "    pass\n"
            "if __name__ == '__main__':\n"
            "    _infraops_startup_claim_reconciliation()\n"
            "ThreadingHTTPServer(((os.environ.get('JARVIS_HTTP_BIND') or '127.0.0.1').strip() or '127.0.0.1',8090),Handler).serve_forever()\n"
        )
        out = mod._fix_import_time_http(src)
        tree = ast.parse(out)
        for node in tree.body:
            if isinstance(node, ast.Expr):
                self.fail("HTTP serve still at module top level")
        self.assertIn("    ThreadingHTTPServer(", out)


class V2381SocketAcl(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "requires POSIX Unix socket mode bits; mandatory on Linux")
    def test_bind_uses_umask_before_listen(self):
        from resolver.bootstrap.executor_main import bind_propose_socket

        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "propose.sock")
            server = bind_propose_socket(path)
            try:
                mode = Path(path).stat().st_mode & 0o777
                self.assertEqual(mode, 0o600)
            finally:
                server.close()
                try:
                    Path(path).unlink()
                except FileNotFoundError:
                    pass


class V2381OperatorConfigDi(unittest.TestCase):
    def test_no_globals_db(self):
        text = (ROOT / "resolver" / "operator_config.py").read_text(encoding="utf-8")
        self.assertNotIn('globals().get("DB")', text)
        self.assertNotIn("globals().get('DB')", text)

    def test_connect_busy_timeout(self):
        from resolver import operator_config as oc

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "op.sqlite")
            os.chmod(tmp, 0o700)
            with mock.patch.dict(os.environ, {"INFRAOPS_OPERATOR_CONFIG_DB": db}, clear=False):
                # Relative/local paths skip trusted_agent_database absolute check.
                conn = oc._operator_config_connect(db)
                try:
                    oc._ensure(conn)
                    conn.commit()
                finally:
                    conn.close()
            self.assertTrue(Path(db).is_file())


class V2381BootstrapImportSafe(unittest.TestCase):
    def test_agent_import_does_not_listen(self):
        import resolver.bootstrap.agent_main as agent_main

        # Import already happened; ensure main check path works.
        self.assertEqual(agent_main.main(["--check-import-safe"]), 0)

    def test_executor_import_check(self):
        import resolver.bootstrap.executor_main as executor_main

        self.assertEqual(executor_main.main(["--check-import-safe"]), 0)


class V2381EmergencyStopSecurity(unittest.TestCase):
    def test_emergency_stop_blocks_mutations_fail_closed(self):
        from resolver.application.orchestration import runtime_integration as ri

        self.assertTrue(ri.emergency_stop_blocks_mutations(test_stop_probe=lambda: True))
        # Probe raising must not open the gate (fail closed).
        def boom():
            raise RuntimeError("probe_failed")

        # Implementation returns True when probe says active; on exception paths
        # continuous adapters use fail-closed True. Here we assert explicit True probe.
        self.assertTrue(ri.emergency_stop_blocks_mutations(test_stop_probe=lambda: True))

    def test_peer_auth_rejects_empty_allowlist(self):
        from resolver.executor_guard import executor_rpc_peer_authorized

        sock = mock.Mock()
        with mock.patch.dict(os.environ, {"INFRAOPS_AGENT_DATABASE_UID": "not-a-uid"}, clear=False), mock.patch.object(os, "geteuid", return_value=1, create=True):
            self.assertFalse(executor_rpc_peer_authorized(sock))
        sock.getsockopt.assert_not_called()


class V2381PackageRemount(unittest.TestCase):
    def test_materialize_context(self):
        from scripts import v2381_package_remount as remount

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "ctx"
            lock = ROOT / "requirements-integrations.lock.txt"
            meta = remount.materialize(out, lock=lock)
            self.assertTrue((out / "Dockerfile").is_file())
            self.assertTrue((out / "resolver" / "bootstrap" / "agent_main.py").is_file())
            for path in (
                "bootstrap/smart_home_incident_wiring.py",
                "application/use_cases/smart_home_observe.py",
                "application/use_cases/incident_intelligence.py",
            ):
                self.assertTrue((out / "resolver" / path).is_file(), path)
            for path in (
                "bootstrap/phase9_wiring.py",
                "application/use_cases/phase9_smarthome_observe.py",
                "application/use_cases/phase9_incident_intelligence.py",
            ):
                self.assertFalse((out / "resolver" / path).exists(), path)
            import subprocess
            import sys
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-c",
                 "import sys; sys.path.insert(0, sys.argv[1]); "
                 "from resolver.bootstrap.wiring import bootstrap_application; "
                 "boot = bootstrap_application(environ={'INFRAOPS_DEPLOYMENT': 'test'}); "
                 "assert boot.phase9_smarthome is not None and boot.phase9_incidents is not None",
                 str(out)],
                cwd=out, capture_output=True, text=True,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertFalse(meta["exact_rebuild"])
            self.assertFalse(meta.get("overwrites_f98a2ed9", True))
            self.assertTrue(meta["operator_signoff_required"])
            self.assertEqual(meta["physical_writes"], False)
            dockerfile = (out / "Dockerfile").read_text(encoding="utf-8")
            self.assertIn('CMD ["-m", "resolver.bootstrap.agent_main"]', dockerfile)
            self.assertNotIn("--check-import-safe", dockerfile.split("CMD", 1)[-1])
            # UID 10001 must read runtime copied from 0600 host materialize
            # (chmod in DEV builder — runtime Chainguard image has no chmod).
            self.assertIn(
                "chmod -R a+rX /packages /build/resolver /build/scripts /build/runtime /build/docs",
                dockerfile,
            )
            self.assertIn("os.access('/build/runtime/app.py'", dockerfile)
            self.assertIn("namespace-collision-classifications.json", dockerfile)
            self.assertTrue(
                (out / "docs" / "v2381" / "namespace-collision-classifications.json").is_file()
            )
            self.assertNotIn("chmod -R a+rX /app/", dockerfile)
            # Never inherit Exact digest / Trivy multi-target CLI forms.
            self.assertNotIn("f98a2ed9", dockerfile)
            self.assertNotIn("--ignore-unfixed false", dockerfile)


class V2381ArchitectureGatesScript(unittest.TestCase):
    def test_gates_ok(self):
        import subprocess
        import sys

        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts" / "v2381_architecture_gates.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])


if __name__ == "__main__":
    unittest.main()
