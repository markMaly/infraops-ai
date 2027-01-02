"""Phase XI production readiness — SHA/version required; stop vs install split."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scripts import production_readiness as ready


class _Handler(BaseHTTPRequestHandler):
    health = {"status": "ok", "version": "2.37"}
    ready_payload = {
        "ready": True,
        "unified_stop_active": False,
        "trusted_database": True,
        "unresolved_claims": 0,
    }

    def log_message(self, *args):
        return

    def do_GET(self):
        if self.path.startswith("/ready"):
            body = json.dumps(self.ready_payload).encode()
            code = 200 if self.ready_payload.get("ready") is True or self.ready_payload.get("unified_stop_active") is True else 503
            if self.ready_payload.get("ready") is not True and self.ready_payload.get("unified_stop_active") is True:
                code = 503
        else:
            body = json.dumps(self.health).encode()
            code = 200
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ProductionReadinessTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        _Handler.health = {"status": "ok", "version": "2.37"}
        _Handler.ready_payload = {
            "ready": True,
            "unified_stop_active": False,
            "trusted_database": True,
            "unresolved_claims": 0,
        }

    def _db(self, folder, *, stop=False, ledgers=True):
        path = Path(folder) / "history.db"
        with sqlite3.connect(path) as db:
            if ledgers:
                db.execute(
                    "CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT, fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT, policy_version TEXT, state TEXT, observed REAL)"
                )
                db.execute(
                    "CREATE TABLE recovery_execution_journal(seq INTEGER PRIMARY KEY, dispatch TEXT, state TEXT, observed REAL, detail TEXT)"
                )
            db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": stop}),),
            )
        return path

    def _artifacts(self, folder, *, agent_bytes=b"app-v237\n", executor_bytes=b"exec-v237\n"):
        agent = Path(folder) / "app.py"
        executor = Path(folder) / "executor.py"
        agent.write_bytes(agent_bytes)
        executor.write_bytes(executor_bytes)
        hashes = {
            "agent_path": hashlib.sha256(agent_bytes).hexdigest(),
            "executor_path": hashlib.sha256(executor_bytes).hexdigest(),
        }
        paths = {"agent_path": str(agent.resolve()), "executor_path": str(executor.resolve())}
        specs = [
            {
                "role": "agent",
                "pid": 4242,
                "exe": "/usr/bin/python3",
                "cmdline_argv": ["/usr/bin/python3", str(agent.resolve())],
            },
            {
                "role": "executor",
                "pid": 4243,
                "exe": "/usr/bin/python3",
                "cmdline_argv": ["/usr/bin/python3", str(executor.resolve())],
            },
        ]

        def reader(pid):
            for spec in specs:
                if spec["pid"] == pid:
                    exact = "\x00".join(spec["cmdline_argv"]).encode("utf-8")
                    return {
                        "pid": pid,
                        "exe": spec["exe"],
                        "interpreter": spec["exe"],
                        "uid": 0,
                        "cgroup": "0::/system.slice/infraops.service",
                        "cmdline": " ".join(spec["cmdline_argv"]),
                        "cmdline_exact": exact,
                    }
            raise ValueError("process_not_found")

        return paths, hashes, specs, reader

    def _identity_kwargs(self, folder):
        paths, hashes, specs, reader = self._artifacts(folder)
        return {
            "artifact_paths": paths,
            "expected_artifact_hashes": hashes,
            "process_specs": specs,
            "process_identity_reader": reader,
        }

    def test_health_only_is_no_go_for_production(self):
        report = ready.evaluate(health_url=self.base + "/health", expected_version="2.37")
        self.assertTrue(report["liveness"])
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("expected_commit_provided", report["failed"])

    def test_missing_expected_sha_cannot_go(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40}), encoding="utf-8")
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit=None,
                state_path=str(state),
                database=str(db),
                scope="production",
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("expected_commit_provided", report["failed"])

    def test_missing_expected_version_cannot_go(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40}), encoding="utf-8")
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version=None,
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("expected_version_provided", report["failed"])

    def test_missing_resolver_settings_cannot_go(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40}), encoding="utf-8")
            path = Path(folder) / "history.db"
            with sqlite3.connect(path) as db:
                db.execute(
                    "CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT, fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT, policy_version TEXT, state TEXT, observed REAL)"
                )
                db.execute(
                    "CREATE TABLE recovery_execution_journal(seq INTEGER PRIMARY KEY, dispatch TEXT, state TEXT, observed REAL, detail TEXT)"
                )
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(path),
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("resolver_settings", report["failed"])

    def test_engaged_stop_compatible_with_software_install(self):
        _Handler.ready_payload = {
            "ready": False,
            "unified_stop_active": True,
            "trusted_database": True,
            "unresolved_claims": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            paths, hashes, specs, reader = self._artifacts(folder)
            state = Path(folder) / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder, stop=True)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="software_install",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                process_specs=specs,
                process_identity_reader=reader,
            )
        self.assertEqual(report["decision"], "GO")
        self.assertTrue(report["software_install_ready"])
        self.assertFalse(report["recovery_execution_ready"])
        self.assertFalse(report["physical_writes_authorized"])

    def test_engaged_stop_blocks_recovery_execution_scope(self):
        _Handler.ready_payload = {
            "ready": False,
            "unified_stop_active": True,
            "trusted_database": True,
            "unresolved_claims": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40}), encoding="utf-8")
            db = self._db(folder, stop=True)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="recovery_execution",
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("emergency_stop_clear", report["failed"])

    def test_engaged_stop_blocks_production_scope(self):
        _Handler.ready_payload = {
            "ready": False,
            "unified_stop_active": True,
            "trusted_database": True,
            "unresolved_claims": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40, "version": "2.37"}), encoding="utf-8")
            db = self._db(folder, stop=True)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertTrue(
            "emergency_stop_clear" in report["failed"] or "ready_endpoint" in report["failed"]
        )

    def test_diagnostic_never_production_go(self):
        report = ready.evaluate(health_url=self.base + "/health", scope="diagnostic")
        self.assertTrue(report["liveness"])
        self.assertEqual(report["decision"], "NO_GO")

    def test_pending_marker_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40, "version": "2.37"}), encoding="utf-8")
            Path(str(state) + ".pending").write_text("{}", encoding="utf-8")
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("pending_marker", report["failed"])

    def test_full_production_scope_go(self):
        with tempfile.TemporaryDirectory() as folder:
            paths, hashes, specs, reader = self._artifacts(folder)
            state = Path(folder) / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                process_specs=specs,
                process_identity_reader=reader,
            )
        self.assertEqual(report["decision"], "GO")
        self.assertFalse(report["physical_writes_authorized"])
        self.assertEqual(report["checks"]["installed_artifact_hashes"]["status"], "PASS")
        self.assertEqual(report["checks"]["running_process_identity"]["status"], "PASS")

    def test_wrong_installed_hash_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            paths, hashes, specs, reader = self._artifacts(folder)
            hashes = {**hashes, "agent_path": "0" * 64}
            state = Path(folder) / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                process_specs=specs,
                process_identity_reader=reader,
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("installed_artifact_hashes", report["failed"])

    def test_stale_process_identity_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            paths, hashes, specs, reader = self._artifacts(folder)

            def stale_reader(pid):
                return {
                    "pid": pid,
                    "exe": "/usr/bin/python3",
                    "cmdline": "python3 old-app.py",
                    "cmdline_exact": b"python3\x00old-app.py",
                }

            state = Path(folder) / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="software_install",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                process_specs=specs,
                process_identity_reader=stale_reader,
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("running_process_identity", report["failed"])

    def test_stop_does_not_mask_unresolved_claims(self):
        """PR12-AUD-001: engaged stop must not hide readiness failures."""
        _Handler.ready_payload = {
            "ready": False,
            "unified_stop_active": True,
            "trusted_database": True,
            "unresolved_claims": 3,
        }
        with tempfile.TemporaryDirectory() as folder:
            paths, hashes, specs, reader = self._artifacts(folder)
            state = Path(folder) / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder, stop=True)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="software_install",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                process_specs=specs,
                process_identity_reader=reader,
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("ready_endpoint", report["failed"])
        self.assertEqual(report["checks"]["ready_endpoint"].get("error"), "unresolved_claims")

    def test_missing_executor_role_fails_identity(self):
        with tempfile.TemporaryDirectory() as folder:
            paths, hashes, specs, reader = self._artifacts(folder)
            specs = [specs[0]]  # agent only
            state = Path(folder) / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                process_specs=specs,
                process_identity_reader=reader,
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("running_process_identity", report["failed"])

    def test_version_mismatch_no_go(self):
        report = ready.evaluate(
            health_url=self.base + "/health",
            expected_version="2.35",
            expected_commit="a" * 40,
            scope="production",
        )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("version", report["failed"])

    def test_stop_observation_conflict_no_go(self):
        _Handler.ready_payload = {
            "ready": True,
            "unified_stop_active": False,
            "trusted_database": True,
            "unresolved_claims": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40, "version": "2.37"}), encoding="utf-8")
            db = self._db(folder, stop=True)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="software_install",
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("stop_state_valid", report["failed"])

    def test_cli_requires_sha_for_production_scope(self):
        import sys
        from unittest.mock import patch

        with patch.object(
            sys,
            "argv",
            [
                "production_readiness.py",
                "--health-url",
                self.base + "/health",
                "--scope",
                "production",
                "--expected-version",
                "2.37",
            ],
        ):
            with self.assertRaises(SystemExit):
                ready.main()

    def test_decode_and_db_edge_failures(self):
        status, body, err = ready._decode_json_body(b"[]", status=200)
        self.assertIsNone(body)
        self.assertEqual(err, "invalid_body")
        status, body, err = ready._decode_json_body(b"{", status=200)
        self.assertEqual(err, "invalid_json")
        status, body, err = ready._decode_json_body(b"x" * 65536, status=200)
        self.assertEqual(err, "response_too_large")
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "missing.db"
            snap = ready._db_snapshot(missing)
            self.assertFalse(snap["ok"])
            self.assertEqual(snap["reason"], "missing")
            path = Path(folder) / "bad.db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT)")
                db.execute("INSERT INTO resolver_settings VALUES (1,'not-json')")
            snap = ready._db_snapshot(path, require_v237_ledgers=False)
            self.assertFalse(snap["ok"])
            self.assertEqual(snap["reason"], "resolver_settings_invalid_json")

    def test_unresolved_claims_and_state_commit_mismatch(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "b" * 40, "version": "2.37"}), encoding="utf-8")
            db = self._db(folder)
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "INSERT INTO recovery_execution_claims VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    ("c" * 64, "INC", 1, "t", 1, "e", "start", "{}", "1", "executing", 1.0),
                )
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertTrue(
            "unresolved_execution_claims" in report["failed"]
            or "deployed_commit" in report["failed"]
        )

    def test_post_install_invalid_commit_and_invalid_scope(self):
        with self.assertRaisesRegex(ValueError, "invalid_readiness_scope"):
            ready.evaluate(health_url=self.base + "/health", scope="not-a-scope")
        report = ready.evaluate(
            health_url=self.base + "/health",
            ready_url=self.base + "/ready",
            expected_version="2.37",
            expected_commit="not-a-sha",
            scope="post_install",
        )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertEqual(
            report["checks"]["expected_commit_provided"]["status"],
            "FAIL",
        )

    def test_ready_stop_not_bool_fails(self):
        _Handler.ready_payload = {
            "ready": True,
            "unified_stop_active": "nope",
            "trusted_database": True,
            "unresolved_claims": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40}), encoding="utf-8")
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="software_install",
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("ready_endpoint", report["failed"])

    def test_trusted_artifact_rejects_symlink_and_world_writable(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            real = base / "app.py"
            real.write_bytes(b"app\n")
            link = base / "linked-app.py"
            link.symlink_to(real)
            # absolute() keeps the symlink path; resolve() would follow it.
            with self.assertRaisesRegex(ValueError, "artifact_symlink_forbidden"):
                ready.verify_trusted_artifact_path(link.absolute())
            # Relative path rejected.
            with self.assertRaisesRegex(ValueError, "artifact_path_not_absolute"):
                ready.verify_trusted_artifact_path(Path("relative.py"))
            # World-writable bits rejected when present.
            agent = base / "writable.py"
            agent.write_bytes(b"x\n")
            os.chmod(agent, 0o666)
            with self.assertRaisesRegex(ValueError, "artifact_writable_by_others"):
                ready.verify_trusted_artifact_path(agent.resolve())
            missing = base / "missing.py"
            with self.assertRaisesRegex(ValueError, "artifact_missing"):
                ready.verify_trusted_artifact_path(missing.absolute())

    def test_stop_does_not_mask_untrusted_database(self):
        _Handler.ready_payload = {
            "ready": False,
            "unified_stop_active": True,
            "trusted_database": False,
            "unresolved_claims": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            paths, hashes, specs, reader = self._artifacts(folder)
            state = Path(folder) / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder, stop=True)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="software_install",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                process_specs=specs,
                process_identity_reader=reader,
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertEqual(report["checks"]["ready_endpoint"].get("error"), "untrusted_database")

    def _fake_proc(self, folder: Path, *, agent_path: Path, executor_path: Path, exe: str = "/usr/bin/python3"):
        proc = folder / "proc"
        for pid, script in ((101, agent_path), (202, executor_path)):
            base = proc / str(pid)
            base.mkdir(parents=True)
            (base / "cmdline").write_bytes(
                b"\x00".join([exe.encode(), str(script.resolve()).encode()]) + b"\x00"
            )
            (base / "exe").symlink_to(exe)
            (base / "status").write_text("Name:\tpython3\nUid:\t0\t0\t0\t0\n", encoding="utf-8")
            (base / "cgroup").write_text("0::/system.slice/infraops.service\n", encoding="utf-8")
        return proc

    def test_discover_running_processes_exact_paths(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            agent = base / "opt" / "app.py"
            executor = base / "opt" / "executor.py"
            agent.parent.mkdir(parents=True)
            agent.write_text("print('a')\n", encoding="utf-8")
            executor.write_text("print('e')\n", encoding="utf-8")
            proc = self._fake_proc(base, agent_path=agent, executor_path=executor)
            specs = ready.discover_running_processes(
                agent_path=str(agent.resolve()),
                executor_path=str(executor.resolve()),
                proc_root=proc,
            )
            roles = {row["role"] for row in specs}
            self.assertEqual(roles, {"agent", "executor"})
            self.assertEqual({row["pid"] for row in specs}, {101, 202})

    def test_discover_running_processes_ambiguous_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            agent = base / "opt" / "app.py"
            executor = base / "opt" / "executor.py"
            agent.parent.mkdir(parents=True)
            agent.write_text("a\n", encoding="utf-8")
            executor.write_text("e\n", encoding="utf-8")
            proc = self._fake_proc(base, agent_path=agent, executor_path=executor)
            # Duplicate agent marker under another pid.
            dup = proc / "303"
            dup.mkdir()
            (dup / "cmdline").write_bytes(
                b"\x00".join([b"/usr/bin/python3", str(agent.resolve()).encode()]) + b"\x00"
            )
            (dup / "exe").symlink_to("/usr/bin/python3")
            (dup / "status").write_text("Name:\tpython3\nUid:\t0\t0\t0\t0\n", encoding="utf-8")
            (dup / "cgroup").write_text("0::/system.slice/infraops.service\n", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx:
                ready.discover_running_processes(
                    agent_path=str(agent.resolve()),
                    executor_path=str(executor.resolve()),
                    proc_root=proc,
                )
            self.assertIn("ambiguous", str(ctx.exception))

    def test_evaluate_discover_processes_passes_identity(self):
        _Handler.ready_payload = {
            "ready": True,
            "unified_stop_active": False,
            "trusted_database": True,
            "unresolved_claims": 0,
        }
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            agent = base / "install" / "app.py"
            executor = base / "install" / "executor.py"
            agent.parent.mkdir(parents=True)
            agent.write_text("agent\n", encoding="utf-8")
            executor.write_text("executor\n", encoding="utf-8")
            hashes = {
                "agent_path": hashlib.sha256(agent.read_bytes()).hexdigest(),
                "executor_path": hashlib.sha256(executor.read_bytes()).hexdigest(),
            }
            paths = {"agent_path": str(agent.resolve()), "executor_path": str(executor.resolve())}
            proc = self._fake_proc(base, agent_path=agent, executor_path=executor)
            state = base / "state.json"
            state.write_text(
                json.dumps({"commit": "a" * 40, "version": "2.37", "hashes": hashes}),
                encoding="utf-8",
            )
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
                artifact_paths=paths,
                expected_artifact_hashes=hashes,
                discover_processes=True,
                proc_root=proc,
            )
        self.assertEqual(report["checks"]["running_process_identity"]["status"], "PASS")
        self.assertTrue(report["checks"]["running_process_identity"].get("discovered"))
        self.assertEqual(report["decision"], "GO")


if __name__ == "__main__":
    unittest.main()
