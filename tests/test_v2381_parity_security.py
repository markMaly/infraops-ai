"""FIX-101 — functional parity + security remediation hermetic gates."""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "build" / "v2381-runtime"


def _ensure_secret_fixture() -> None:
    path = Path("/run/secrets/openai")
    if path.is_file():
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("ci-fixture\n", encoding="utf-8")
        os.chmod(path, 0o600)
    except PermissionError:
        # Fall back to sudo like CI artifact jobs.
        subprocess.run(
            ["sudo", "mkdir", "-p", "/run/secrets"],
            check=False,
            capture_output=True,
        )
        subprocess.run(
            ["bash", "-lc", "echo ci-fixture | sudo tee /run/secrets/openai >/dev/null"],
            check=True,
        )
        subprocess.run(
            ["sudo", "chown", f"{os.getuid()}:{os.getgid()}", "/run/secrets/openai"],
            check=False,
        )
        subprocess.run(["sudo", "chmod", "600", "/run/secrets/openai"], check=False)


def _ensure_runtime():
    _ensure_secret_fixture()
    os.environ.setdefault("OPENAI_MODEL", "gpt-test")
    os.environ["INFRAOPS_V2381_RUNTIME_DIR"] = str(RUNTIME)
    # Generated app opens DB at import — use private path under build/.
    db = RUNTIME / "history.db"
    if not db.is_file():
        db.parent.mkdir(parents=True, exist_ok=True)
        db.touch()
        os.chmod(db, 0o600)
    os.environ["INFRAOPS_AGENT_DATABASE"] = str(db.resolve())
    os.environ.setdefault("INFRAOPS_AGENT_STOP_DATABASE", str(db.resolve()))
    from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, reset_runtime_caches

    reset_runtime_caches()
    ensure_runtime_materialized(RUNTIME)


class ParityMatrices(unittest.TestCase):
    def test_endpoint_matrix_complete(self):
        data = json.loads((ROOT / "docs/v2381/endpoint-parity-matrix.json").read_text())
        self.assertEqual(data["parity"], "full")
        self.assertEqual(data["missing"], [])
        self.assertGreaterEqual(data["path_count"], 100)

    def test_worker_matrix_complete(self):
        data = json.loads((ROOT / "docs/v2381/worker-parity-matrix.json").read_text())
        self.assertEqual(data["parity"], "full")
        self.assertEqual(data["missing"], [])
        self.assertGreaterEqual(data["worker_count"], 60)

    def test_executor_ops_no_placeholders(self):
        data = json.loads((ROOT / "docs/v2381/executor-ops-parity-matrix.json").read_text())
        self.assertTrue(data["placeholders_forbidden"])
        self.assertEqual(data["missing"], [])
        self.assertGreaterEqual(data["op_count"], 40)


class RuntimeBundleParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def test_runtime_contains_full_surface(self):
        text = (RUNTIME / "app.py").read_text(encoding="utf-8")
        for needle in (
            "/chat",
            "/ready",
            "/operator-config",
            "/grafana-webhook",
            "/hybrid-ai",
            "class Handler(",
            "def infraops_main_startup(",
            "start_observed_worker(",
        ):
            self.assertIn(needle, text)
        exec_text = (RUNTIME / "executor.py").read_text(encoding="utf-8")
        self.assertIn("def dispatch(", exec_text)
        self.assertIn("full_auto_service_start", exec_text)

    def test_handler_resolves_from_runtime(self):
        from resolver.bootstrap import agent_handler as ah

        handler = ah.resolve_handler()
        self.assertTrue(hasattr(handler, "do_GET"))
        self.assertTrue(hasattr(handler, "do_POST"))
        stub = Path(ah.__file__).read_text(encoding="utf-8")
        self.assertIn("runtime bundle", stub.lower())
        self.assertNotIn("accepted_shadow", stub)

    def test_dispatch_no_placeholder_success(self):
        from resolver.bootstrap.executor_dispatch import dispatch

        result = dispatch({"_ui": "definitely_not_a_real_op_zz"})
        self.assertNotIn(result.get("note"), ("ui_bridge_noop_under_estop_or_shadow",))
        self.assertNotEqual(result.get("status"), "ok")


class SecurityUnauthenticated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def _fake(self, path="/metrics/workers", headers=None, client=("203.0.113.10", 12345)):
        from resolver.bootstrap import agent_handler as ah

        ah._WRAPPED = None  # noqa: SLF001
        handler_cls = ah.resolve_handler()

        class FakeHandler(handler_cls):
            def __init__(self):
                self.path = path
                self.headers = headers or {}
                self.client_address = client
                self._code = None
                self._body = None

            def respond(self, status, data, ctype="application/json", headers=None):
                self._code = status
                self._body = data

            def valid(self):
                return True

        return FakeHandler()

    def test_sensitive_routes_deny_without_auth(self):
        with mock.patch("resolver.cloudflare_access.access_misconfigured", return_value=True):
            h = self._fake()
            h.do_GET()
            self.assertEqual(h._code, 401)

    def test_origin_access_gate_typeerror_fail_closed(self):
        """FIX-103: TypeError from origin_access_gate must deny (never return True)."""
        with mock.patch("resolver.cloudflare_access.access_misconfigured", return_value=False):
            with mock.patch("resolver.cloudflare_access.access_required", return_value=False):
                with mock.patch("resolver.cloudflare_access.access_enforced", return_value=False):
                    with mock.patch(
                        "resolver.cloudflare_access.origin_access_gate",
                        side_effect=TypeError("signature_drift"),
                    ):
                        h = self._fake()
                        h.do_GET()
                        self.assertEqual(h._code, 401)

    def test_malformed_cf_jwt_fail_closed(self):
        with mock.patch.dict(
            os.environ,
            {
                "INFRAOPS_DEPLOYMENT": "production",
                "JARVIS_CF_ACCESS_TEAM": "example",
                "JARVIS_CF_ACCESS_AUD": "aud-1",
            },
            clear=False,
        ):
            h = self._fake(headers={"Cf-Access-Jwt-Assertion": "not.a.jwt"})
            h.do_GET()
            self.assertEqual(h._code, 401)

    def test_direct_origin_unauthenticated_fail_closed(self):
        with mock.patch.dict(
            os.environ,
            {
                "INFRAOPS_DEPLOYMENT": "production",
                "JARVIS_CF_ACCESS_TEAM": "example",
                "JARVIS_CF_ACCESS_AUD": "aud-1",
            },
            clear=False,
        ):
            h = self._fake(headers={}, client=("203.0.113.50", 443))
            h.do_GET()
            self.assertEqual(h._code, 401)

    def test_parity_auth_uses_exact_origin_access_gate_contract(self):
        """Validate keyword contract matches origin_access_gate signature."""
        import inspect

        from resolver.cloudflare_access import origin_access_gate

        params = inspect.signature(origin_access_gate).parameters
        for required in ("path", "headers_get", "host_valid"):
            self.assertIn(required, params)
        self.assertIn("client_address", params)
        # Handler source must not contain the old fail-open TypeError branch.
        from resolver.bootstrap import agent_handler as ah

        src = Path(ah.__file__).read_text(encoding="utf-8")
        self.assertNotIn("except TypeError:\n                    return True", src)
        self.assertIn("origin_access_gate(", src)


class RuntimeNamespaceSafety(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def test_assert_runtime_namespace_safety(self):
        from resolver.bootstrap.runtime_loader import (
            AGENT_MODULE_NAME,
            EXECUTOR_MODULE_NAME,
            assert_runtime_namespace_safety,
            load_agent_runtime,
            reset_runtime_caches,
        )

        reset_runtime_caches()
        load_agent_runtime()
        evidence = assert_runtime_namespace_safety(RUNTIME)
        self.assertTrue(evidence["ok"])
        self.assertFalse(evidence["complete_module_isolation"])
        self.assertEqual(evidence["agent_module"], AGENT_MODULE_NAME)
        self.assertEqual(evidence["executor_module"], EXECUTOR_MODULE_NAME)
        self.assertNotEqual(AGENT_MODULE_NAME, EXECUTOR_MODULE_NAME)
        self.assertNotIn("app", (AGENT_MODULE_NAME, EXECUTOR_MODULE_NAME))
        # FIX-110: both artifacts audited (functions/classes/constants/imports/globals).
        self.assertTrue(evidence.get("executor_symbols_analyzed"))
        self.assertTrue(evidence.get("unknown_divergent_fails_ci"))
        self.assertTrue(evidence.get("reviewed_hash_pins_required"))
        self.assertEqual(evidence.get("soft"), [])
        self.assertEqual(len(evidence.get("qualified_connect") or []), 3)
        self.assertGreater(evidence["agent_audit"]["function_count"], 0)
        self.assertGreater(evidence["executor_audit"]["function_count"], 0)
        self.assertGreater(evidence["agent_audit"]["import_count"], 0)
        self.assertIn("multi_def_functions", evidence["executor_audit"])
        self.assertIn("mutable_globals", evidence["executor_audit"])
        self.assertTrue(evidence.get("classifications"))
        classes = {row.get("classification") for row in evidence["classifications"]}
        self.assertIn("body_identical_reviewed", classes)
        self.assertNotIn("unknown_divergent", classes)
        self.assertNotIn("reviewed_hash_drift", classes)
        self.assertNotIn("reviewed_missing_hash_pin", classes)
        # FIX-118: reviewed/tip-shadow rows carry pinned semantic hashes.
        pinned_rows = [
            row
            for row in evidence["classifications"]
            if row.get("classification") in ("tip_shadow_reviewed", "reviewed_divergent")
            and row.get("kind") in ("functions", "constants", "mutable_globals", "cross_category")
        ]
        self.assertTrue(pinned_rows)
        for row in pinned_rows:
            if row.get("kind") == "cross_category":
                self.assertTrue(row.get("semantic_hashes_by_category"))
            else:
                self.assertTrue(row.get("semantic_hashes"))


class ProfilesCollisionSemantics(unittest.TestCase):
    """FIX-118: divergent PROFILES — prove integration + Wi-Fi both remain correct."""

    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def test_package_modules_preserve_both_profiles(self):
        from resolver.integration_profiles import PROFILES as integration_profiles
        from resolver.integration_profiles import validate_profile
        from resolver.personal_automation import PROFILES as wifi_profiles
        from resolver.personal_automation import apply_infrastructure_profile

        self.assertIsInstance(integration_profiles, dict)
        self.assertIn("jira", integration_profiles)
        self.assertIn("fibaro", integration_profiles)
        validated = validate_profile(
            "jira",
            "https://example.atlassian.net/",
            {"email": "ops@example.com", "token": "x" * 20, "project": "OPS"},
        )
        self.assertEqual(validated["project"], "OPS")

        self.assertIsInstance(wifi_profiles, frozenset)
        self.assertIn("normal_home", wifi_profiles)
        self.assertIn("gaming", wifi_profiles)
        applied = apply_infrastructure_profile("normal_home", {"monitoring_frequency": "normal"})
        self.assertEqual(applied["profile"], "normal_home")
        self.assertFalse(applied["critical_monitoring_disabled"])
        self.assertFalse(applied["emergency_stop_bypassed"])

    def test_flatten_tip_last_wins_is_wifi_but_packages_remain(self):
        from resolver.bootstrap.runtime_loader import load_agent_runtime, reset_runtime_caches
        from resolver.integration_profiles import PROFILES as integration_profiles
        from resolver.personal_automation import PROFILES as wifi_profiles

        reset_runtime_caches()
        mod = load_agent_runtime()
        tip = getattr(mod, "PROFILES")
        # Flatten collision last-wins is the Wi-Fi frozenset — not an approval by name alone.
        self.assertIsInstance(tip, frozenset)
        self.assertEqual(tip, wifi_profiles)
        self.assertNotEqual(type(tip), type(integration_profiles))
        self.assertIn("jira", integration_profiles)
        self.assertNotIn("jira", tip)


class RealHttpParitySmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def test_health_ready_ui_without_starting_all_workers(self):
        from resolver.bootstrap import agent_handler as ah

        handler = ah.resolve_handler()
        port = None
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        os.environ["INFRAOPS_AGENT_HTTP_PORT"] = str(port)
        httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        import threading

        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as resp:
                body = json.loads(resp.read().decode())
            self.assertIn("status", body)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8", errors="replace")
            for marker in ("JARVIS", "data-theme=", "/manifest.webmanifest"):
                self.assertIn(marker, html)
            # Direct-origin unauthenticated sensitive path should not be 200 OK empty success.
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics/workers", timeout=3) as resp:
                    code = resp.status
            except urllib.error.HTTPError as exc:
                code = exc.code
            self.assertNotEqual(code, 200)
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    unittest.main()
