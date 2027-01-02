"""NordPass reliability acceptance with synthetic credentials and an isolated CLI fixture."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from resolver.application.use_cases.credential_manager import credential_manager_disable, credential_manager_resolve_secret
from resolver.application.use_cases.integration_management import integration_management_save
from resolver.application.use_cases.nordpass_credentials import (
    nordpass_credentials_enroll,
    nordpass_credentials_failure_group,
    nordpass_credentials_provision,
    nordpass_credentials_status,
    nordpass_credentials_validate,
)
from resolver.application.use_cases.resolution_execution import resolution_request_begin, resolution_request_verify
from resolver.infrastructure.persistence.integration_management_store import IntegrationManagementStore
from resolver.infrastructure.persistence import workspace_store as _workspace_store_bind  # noqa: F401
from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema
from resolver.infrastructure.secrets.nordpass_provider import (
    NordPassProviderError,
    nordpass_metrics_snapshot,
    nordpass_run,
    nordpass_write_provisioned_secret,
)
from resolver.readiness_observability import render_prometheus_metrics


ITEM = "550e8400-e29b-41d4-a716-446655440000"
SECRET = "synthetic-nordpass-token"


class NordPassReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "mgmt.db")
        self.state = self.root / "np-state.json"
        self.calls = self.root / "calls.log"
        self.cli = self.root / "np"
        self.cli.write_text(Path(__file__).with_name("fake_nordpass_cli.py").read_text(encoding="utf-8"), encoding="utf-8")
        self.cli.chmod(0o755)
        self.secrets = self.root / "secrets"
        self.secrets.mkdir()
        self._env = {key: os.environ.get(key) for key in (
            "INFRAOPS_NORDPASS_CLI", "INFRAOPS_NORDPASS_ALLOW_TEST_CLI", "INFRAOPS_NORDPASS_FAKE_STATE",
            "INFRAOPS_NORDPASS_FAKE_CALLS", "INFRAOPS_NORDPASS_ACCOUNT", "INFRAOPS_NORDPASS_FOLDER",
            "INFRAOPS_NORDPASS_MODE", "INFRAOPS_SECRET_DIR", "INFRAOPS_NORDPASS_STATE",
            "INFRAOPS_NORDPASS_MAX_REQUESTS_PER_MINUTE", "INFRAOPS_NORDPASS_MAX_RETRIES",
        )}
        os.environ["INFRAOPS_NORDPASS_CLI"] = str(self.cli)
        os.environ["INFRAOPS_NORDPASS_ALLOW_TEST_CLI"] = "1"
        os.environ["INFRAOPS_NORDPASS_FAKE_STATE"] = str(self.state)
        os.environ["INFRAOPS_NORDPASS_FAKE_CALLS"] = str(self.calls)
        os.environ["INFRAOPS_NORDPASS_ACCOUNT"] = "infraops@example.invalid"
        os.environ["INFRAOPS_NORDPASS_FOLDER"] = "InfraOps"
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_DIRECT"
        os.environ["INFRAOPS_SECRET_DIR"] = str(self.secrets)
        os.environ["INFRAOPS_NORDPASS_STATE"] = str(self.root / "coord.sqlite")
        os.environ["INFRAOPS_NORDPASS_MAX_RETRIES"] = "1"
        self._write_state()
        IntegrationManagementStore(self.db)
        workspace_ensure_schema(self.db)

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def _write_state(self, **extra):
        payload = {
            "signed_in": True, "locked": False, "account": "infraops@example.invalid",
            "items": [{"id": ITEM, "title": "Jira", "type": "password", "folder": "InfraOps", "password": SECRET, "updated": "1"}],
        }
        payload.update(extra)
        self.state.write_text(json.dumps(payload), encoding="utf-8")

    def _calls(self):
        if not self.calls.exists():
            return []
        return [json.loads(line) for line in self.calls.read_text(encoding="utf-8").splitlines() if line]

    def _enroll(self, profile_id="jira-np"):
        return nordpass_credentials_enroll(
            self.db,
            {"id": profile_id, "display_name": "Jira", "credential_type": "api_token", "nordpass_item_id": ITEM, "nordpass_account": "infraops@example.invalid", "allowed_integrations": ["jira"], "environment": "lab"},
            actor="alice",
            role="admin",
        )

    def test_a_provisioned_reads_do_not_call_nordpass(self):
        self._enroll()
        nordpass_credentials_provision(self.db, "jira-np", actor="alice", role="admin")
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_PROVISIONED"
        before = len(self._calls())
        for _ in range(10000):
            self.assertEqual(credential_manager_resolve_secret(self.db, "jira-np"), SECRET.encode("utf-8"))
        self.assertEqual(len(self._calls()), before)
        self.assertGreaterEqual(nordpass_metrics_snapshot()["local_reads_total"], 10000)

    def test_b_concurrent_direct_reads_are_coalesced(self):
        self._enroll()
        def read(_index):
            return credential_manager_resolve_secret(self.db, "jira-np")
        with ThreadPoolExecutor(max_workers=20) as pool:
            values = list(pool.map(read, range(100)))
        self.assertEqual(values, [SECRET.encode("utf-8")] * 100)
        item_gets = [call for call in self._calls() if call[:2] == ["item", "get"] and "--field" in call]
        self.assertLessEqual(len(item_gets), 10)
        self.assertGreaterEqual(nordpass_metrics_snapshot()["requests_coalesced_total"], 1)

    def test_c_d_h_local_secret_survives_provider_outage_and_revocation_denies(self):
        self._enroll()
        nordpass_credentials_provision(self.db, "jira-np", actor="alice", role="admin")
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_PROVISIONED"
        self._write_state(unavailable=True, signed_in=False, locked=True)
        os.environ.pop("INFRAOPS_NORDPASS_CLI", None)
        self.assertEqual(credential_manager_resolve_secret(self.db, "jira-np"), SECRET.encode("utf-8"))
        credential_manager_disable(self.db, "jira-np", actor="alice", role="admin")
        with self.assertRaises(KeyError):
            credential_manager_resolve_secret(self.db, "jira-np")

    def test_e_locked_vault_is_not_retried(self):
        self._write_state(locked=True)
        status = nordpass_credentials_validate(self.db, actor="alice")
        self.assertTrue(status["vault_locked"])
        locked_calls = [call for call in self._calls() if call[:1] == ["whoami"]]
        self.assertLessEqual(len(locked_calls), 2)
        self.assertFalse(any(call[:1] == ["unlock"] for call in self._calls()))

    def test_f_rate_limit_is_bounded(self):
        os.environ["INFRAOPS_NORDPASS_MAX_REQUESTS_PER_MINUTE"] = "2"
        os.environ["INFRAOPS_NORDPASS_MAX_RETRIES"] = "0"
        nordpass_run(["--version"])
        nordpass_run(["whoami", "--format", "json"])
        with self.assertRaises(NordPassProviderError) as caught:
            nordpass_run(["--version"])
        self.assertEqual(str(caught.exception), "RATE_LIMITED")
        self.assertGreaterEqual(nordpass_metrics_snapshot()["rate_limited_total"], 1)

    def test_i_shared_failure_is_one_group(self):
        self._enroll()
        store = IntegrationManagementStore(self.db)
        for ident in ("jira-a", "jira-b", "jira-c"):
            store.save_integration({
                "id": ident, "owner": "alice", "enabled": True, "draft": False, "config_version": 1, "updated": 1,
                "payload": {"integration_type": "jira", "endpoint": "https://jira.example", "credential_profile": "jira-np", "environment": "lab"},
            })
            store.record_diagnostic(ident, "CREDENTIAL_EXPIRED", {"state": "CREDENTIAL_EXPIRED"})
        grouped = nordpass_credentials_failure_group(self.db)
        self.assertEqual(len(grouped["groups"]), 1)
        self.assertEqual(grouped["groups"][0]["affected_count"], 3)
        self.assertFalse(grouped["groups"][0]["recommend_infrastructure_restart"])

    def test_k_unauthorized_reference_is_denied(self):
        with self.assertRaises(KeyError):
            credential_manager_resolve_secret(self.db, "missing-profile")

    def test_l_interrupted_replacement_keeps_previous_secret(self):
        target = self.secrets / ITEM
        target.write_bytes(b"previous-secret")
        os.chmod(target, 0o600)
        original = os.replace
        def boom(src, dst):
            raise OSError("interrupted")
        os.replace = boom
        try:
            with self.assertRaises(OSError):
                nordpass_write_provisioned_secret(ITEM, b"replacement-secret")
        finally:
            os.replace = original
        self.assertEqual(target.read_bytes(), b"previous-secret")
        self.assertFalse((self.secrets / ("." + ITEM)).exists())

    def test_m_dashboard_status_does_not_call_cli(self):
        self._enroll()
        before = len(self._calls())
        for _ in range(100):
            status = nordpass_credentials_status(self.db)
            self.assertFalse(status["dashboard_cli_invoked"])
            self.assertNotIn(SECRET, json.dumps(status))
        self.assertEqual(len(self._calls()), before)

    def test_n_credential_change_invalidates_recovery_plan(self):
        self._enroll()
        resolution_request_begin(self.db, "inc-np", "req-np", config={"v": 1})
        store = IntegrationManagementStore(self.db)
        profile = store.get_profile("jira-np")
        store.save_profile({
            "id": "jira-np", "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
            "secret_ref": profile["secret_ref"], "version": int(profile["version"]) + 1, "state": "active",
            "created": profile["created"], "updated": profile["updated"], "expires_at": profile.get("expires_at"),
        })
        result = resolution_request_verify(self.db, "inc-np", "req-np", healthy=True, elapsed_seconds=1900, config={"v": 1})
        self.assertEqual(result["reason"], "credential_changed")

    def test_p_metrics_and_status_redact_secrets(self):
        text = render_prometheus_metrics({"ready": True})
        self.assertIn("infraops_nordpass_requests_total", text)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(ITEM, text)
        self.assertNotIn("infraops@example.invalid", text)

    def test_g_failed_rotation_preserves_previous_credential(self):
        expected = {"token": SECRET}

        class Probe(BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization") or ""
                if self.path != "/rest/api/2/myself" or auth != "Bearer " + expected["token"]:
                    self.send_response(401)
                    self.end_headers()
                    return
                body = b'{"accountId":"acct-np","displayName":"nordpass"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Probe)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self._enroll()
        nordpass_credentials_provision(self.db, "jira-np", actor="alice", role="admin")
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_PROVISIONED"
        integration_management_save(
            self.db,
            {
                "id": "jira-np-bind",
                "integration_type": "jira",
                "endpoint": "http://127.0.0.1:%d" % server.server_address[1],
                "credential_profile": "jira-np",
                "environment": "lab",
                "expected_identity": "acct-np",
                "monitoring_enabled": True,
            },
            actor="alice",
            role="admin",
            activate=True,
        )
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_DIRECT"
        self._write_state(items=[{"id": ITEM, "title": "Jira", "type": "password", "folder": "InfraOps", "password": "rotated-bad-token", "updated": "2"}])
        result = nordpass_credentials_provision(self.db, "jira-np", actor="alice", role="admin")
        self.assertFalse(result["provisioned"])
        self.assertTrue(result["previous_credential_preserved"])
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_PROVISIONED"
        self.assertEqual(credential_manager_resolve_secret(self.db, "jira-np"), SECRET.encode("utf-8"))

    def test_j_workers_share_one_request_budget(self):
        os.environ["INFRAOPS_NORDPASS_MAX_REQUESTS_PER_MINUTE"] = "4"
        os.environ["INFRAOPS_NORDPASS_MAX_RETRIES"] = "0"
        script = (
            "import os, sys\n"
            "from resolver.infrastructure.secrets.nordpass_provider import NordPassProviderError, nordpass_run\n"
            "ok = 0\n"
            "limited = 0\n"
            "for _ in range(4):\n"
            "    try:\n"
            "        nordpass_run(['--version'])\n"
            "        ok += 1\n"
            "    except NordPassProviderError as exc:\n"
            "        limited += str(exc) == 'RATE_LIMITED'\n"
            "print(ok, limited)\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
        workers = [
            subprocess.Popen([sys.executable, "-c", script], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            for _ in range(2)
        ]
        totals = [0, 0]
        for worker in workers:
            out, err = worker.communicate(timeout=30)
            self.assertEqual(worker.returncode, 0, err)
            ok, limited = [int(part) for part in out.split()]
            totals[0] += ok
            totals[1] += limited
        self.assertLessEqual(totals[0], 4)
        self.assertGreaterEqual(totals[1], 1)

    def test_o_provider_restore_does_not_storm(self):
        os.environ["INFRAOPS_NORDPASS_MAX_RETRIES"] = "0"
        os.environ["INFRAOPS_NORDPASS_CIRCUIT_BREAKER_SECONDS"] = "30"
        self._write_state(unavailable=True)
        for _ in range(3):
            with self.assertRaises(NordPassProviderError):
                nordpass_run(["--version"])
        opened = len(self._calls())
        with self.assertRaises(NordPassProviderError):
            nordpass_run(["--version"])
        self.assertEqual(len(self._calls()), opened)
        self._write_state(unavailable=False)
        from resolver.infrastructure.secrets import nordpass_provider
        nordpass_provider._state_set("circuit_opened_at", "0")
        nordpass_run(["--version"])
        restored = len(self._calls())
        for _ in range(5):
            nordpass_credentials_status(self.db)
        self.assertEqual(len(self._calls()), restored)
        self.assertLessEqual(restored - opened, 2)

    def test_recovery_requires_fresh_validation_evidence(self):
        self._enroll()
        nordpass_credentials_provision(self.db, "jira-np", actor="alice", role="admin")
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_PROVISIONED"
        store = IntegrationManagementStore(self.db)
        store.save_integration({
            "id": "jira-recovery", "owner": "alice", "enabled": True, "draft": False, "config_version": 1, "updated": 1,
            "payload": {"integration_type": "jira", "endpoint": "https://jira.example", "credential_profile": "jira-np", "environment": "lab", "recovery_enabled": True},
        })
        denied = resolution_request_begin(self.db, "inc-recovery", "req-recovery")
        self.assertFalse(denied["accepted"])
        self.assertEqual(denied["reason"], "credential_evidence_unavailable")
        profile = store.get_profile("jira-np")
        store.save_profile({
            "id": "jira-np", "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
            "secret_ref": profile["secret_ref"], "version": profile["version"], "state": "active",
            "created": profile["created"], "updated": profile["updated"], "expires_at": profile.get("expires_at"),
            "last_validated": __import__("time").time(),
        })
        accepted = resolution_request_begin(self.db, "inc-recovery-ok", "req-recovery-ok")
        self.assertTrue(accepted["accepted"])

    def test_abandoned_concurrency_reservation_expires(self):
        from resolver.infrastructure.secrets import nordpass_provider as provider

        provider._reserve_budget()
        with self.assertRaises(NordPassProviderError) as blocked:
            provider._reserve_budget()
        self.assertEqual(str(blocked.exception), "RATE_LIMITED")
        import sqlite3
        with sqlite3.connect(os.environ["INFRAOPS_NORDPASS_STATE"]) as conn:
            conn.execute("UPDATE nordpass_reservations SET expires_at=?", (0,))
            conn.commit()
        reservation = provider._reserve_budget()
        self.assertTrue(reservation)
        provider._release_budget(reservation)
        nordpass_run(["--version"])

    def test_symlink_and_traversal_are_rejected(self):
        with self.assertRaises(NordPassProviderError):
            nordpass_write_provisioned_secret("../escape", b"nope")
        outside = self.root / "outside"
        outside.write_bytes(b"outside")
        link = self.secrets / ITEM
        link.symlink_to(outside)
        with self.assertRaises(NordPassProviderError):
            nordpass_write_provisioned_secret(ITEM, b"replacement")


if __name__ == "__main__":
    unittest.main()
