"""NordPass credentials consumed by real integration diagnostics, using isolated fixtures."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from resolver.application.use_cases.credential_manager import credential_manager_disable, credential_manager_resolve_secret
from resolver.application.use_cases.credential_rotation import credential_rotation_rollback, credential_rotation_stage
from resolver.application.use_cases.integration_management import integration_management_save, integration_management_test
from resolver.application.use_cases.nordpass_credentials import (
    nordpass_credentials_bind,
    nordpass_credentials_enroll,
    nordpass_credentials_failure_group,
    nordpass_credentials_provision,
    nordpass_credentials_status,
)
from resolver.application.use_cases.resolution_execution import resolution_request_begin, resolution_request_verify
from resolver.infrastructure.persistence.integration_management_store import IntegrationManagementStore
from resolver.infrastructure.persistence import workspace_store as _workspace_store_bind  # noqa: F401
from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema


ITEM = "550e8400-e29b-41d4-a716-446655440000"
SECRET = "good-token"


class _Jira(BaseHTTPRequestHandler):
    def do_GET(self):
        auth = self.headers.get("Authorization") or ""
        if self.path != "/rest/api/2/myself":
            self.send_response(404)
            self.end_headers()
            return
        if auth != "Bearer " + SECRET:
            self.send_response(401)
            self.end_headers()
            return
        body = json.dumps({"accountId": "acct-np", "displayName": "nordpass"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        return


class NordPassRuntimeConsumptionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "mgmt.db")
        self.state = self.root / "np-state.json"
        self.cli = self.root / "np"
        self.cli.write_text(Path(__file__).with_name("fake_nordpass_cli.py").read_text(encoding="utf-8"), encoding="utf-8")
        self.cli.chmod(0o755)
        self.secrets = self.root / "secrets"
        self.secrets.mkdir()
        self._env = {key: os.environ.get(key) for key in (
            "INFRAOPS_NORDPASS_CLI", "INFRAOPS_NORDPASS_ALLOW_TEST_CLI", "INFRAOPS_NORDPASS_FAKE_STATE",
            "INFRAOPS_NORDPASS_ACCOUNT", "INFRAOPS_NORDPASS_FOLDER", "INFRAOPS_NORDPASS_MODE", "INFRAOPS_SECRET_DIR",
        )}
        os.environ["INFRAOPS_NORDPASS_CLI"] = str(self.cli)
        os.environ["INFRAOPS_NORDPASS_ALLOW_TEST_CLI"] = "1"
        os.environ["INFRAOPS_NORDPASS_FAKE_STATE"] = str(self.state)
        os.environ["INFRAOPS_NORDPASS_ACCOUNT"] = "infraops@example.invalid"
        os.environ["INFRAOPS_NORDPASS_FOLDER"] = "InfraOps"
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_DIRECT"
        os.environ["INFRAOPS_SECRET_DIR"] = str(self.secrets)
        self.state.write_text(json.dumps({
            "signed_in": True, "locked": False, "account": "infraops@example.invalid",
            "items": [{"id": ITEM, "title": "Jira", "type": "password", "folder": "InfraOps", "password": SECRET, "updated": "1"}],
        }), encoding="utf-8")
        IntegrationManagementStore(self.db)
        workspace_ensure_schema(self.db)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Jira)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=0.01), daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)
        self.endpoint = "http://127.0.0.1:%d" % self.server.server_address[1]

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def _stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _enroll_and_bind(self):
        nordpass_credentials_enroll(
            self.db,
            {
                "id": "jira-np",
                "display_name": "Jira",
                "credential_type": "api_token",
                "nordpass_item_id": ITEM,
                "nordpass_account": "infraops@example.invalid",
                "allowed_integrations": ["jira"],
                "environment": "lab",
            },
            actor="alice",
            role="admin",
        )
        integration_management_save(
            self.db,
            {"id": "jira-np-1", "integration_type": "jira", "endpoint": self.endpoint, "credential_profile": "jira-np", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        nordpass_credentials_bind(
            self.db,
            {"profile_id": "jira-np", "integration_id": "jira-np-1", "integration_type": "jira", "environment": "lab"},
            actor="alice",
            role="admin",
        )

    def test_direct_adapter_consumes_enrolled_profile(self):
        self._enroll_and_bind()
        status = nordpass_credentials_status(self.db)
        self.assertFalse(status["unattended_direct_supported"])
        result = integration_management_test(self.db, "jira-np-1")
        self.assertEqual(result["state"], "HEALTHY")
        self.assertEqual(result.get("authenticated_identity"), "acct-np")
        self.assertNotIn(SECRET, json.dumps(result))

    def test_provisioned_secret_survives_restart_and_missing_file_fails_closed(self):
        self._enroll_and_bind()
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_PROVISIONED"
        provisioned = nordpass_credentials_provision(self.db, "jira-np", actor="alice", role="admin")
        self.assertTrue(provisioned["provisioned"])
        self.state.write_text(json.dumps({"signed_in": False, "locked": True, "account": "infraops@example.invalid", "items": []}), encoding="utf-8")
        os.environ.pop("INFRAOPS_NORDPASS_CLI", None)
        self.assertEqual(credential_manager_resolve_secret(self.db, "jira-np"), SECRET.encode("utf-8"))
        healthy = integration_management_test(self.db, "jira-np-1")
        self.assertEqual(healthy["state"], "HEALTHY")
        (self.secrets / ITEM).unlink()
        missing = integration_management_test(self.db, "jira-np-1")
        self.assertEqual(missing["state"], "CREDENTIAL_UNAVAILABLE")
        self.assertNotEqual(missing["state"], "HEALTHY")

    def test_locked_vault_expired_and_revoked_credentials_cannot_activate(self):
        self._enroll_and_bind()
        self.state.write_text(json.dumps({
            "signed_in": True, "locked": True, "account": "infraops@example.invalid",
            "items": [{"id": ITEM, "title": "Jira", "type": "password", "folder": "InfraOps", "password": SECRET, "updated": "1"}],
        }), encoding="utf-8")
        locked = integration_management_test(self.db, "jira-np-1")
        self.assertEqual(locked["state"], "CREDENTIAL_UNAVAILABLE")
        store = IntegrationManagementStore(self.db)
        profile = store.get_profile("jira-np")
        store.save_profile({
            "id": "jira-np", "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
            "secret_ref": profile["secret_ref"], "version": profile["version"], "state": "active",
            "created": profile["created"], "updated": profile["updated"], "expires_at": 1,
            "last_validated": profile.get("last_validated"), "last_rotated": profile.get("last_rotated"),
        })
        expired = integration_management_test(self.db, "jira-np-1")
        self.assertEqual(expired["state"], "CREDENTIAL_EXPIRED")
        credential_manager_disable(self.db, "jira-np", actor="alice", role="admin")
        with self.assertRaises(ValueError):
            credential_rotation_stage(self.db, "jira-np", "unused", actor="alice", role="admin")
        with self.assertRaises(ValueError):
            credential_rotation_rollback(self.db, "jira-np", actor="alice", role="admin")

    def test_shared_failure_group_and_recovery_plan_revalidation(self):
        self._enroll_and_bind()
        integration_management_save(
            self.db,
            {"id": "jira-np-2", "integration_type": "jira", "endpoint": self.endpoint, "credential_profile": "jira-np", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        store = IntegrationManagementStore(self.db)
        store.record_diagnostic("jira-np-1", "AUTHENTICATION_FAILED", {"state": "AUTHENTICATION_FAILED"})
        store.record_diagnostic("jira-np-2", "AUTHENTICATION_FAILED", {"state": "AUTHENTICATION_FAILED"})
        grouped = nordpass_credentials_failure_group(self.db)
        self.assertEqual(grouped["groups"][0]["affected_count"], 2)
        resolution_request_begin(self.db, "inc-np", "req-np", config={"v": 1})
        profile = store.get_profile("jira-np")
        store.save_profile({
            "id": "jira-np",
            "owner": profile["owner"],
            "metadata": profile,
            "provider": profile["secret_provider"],
            "secret_ref": profile["secret_ref"],
            "version": int(profile["version"]) + 1,
            "state": "active",
            "created": profile["created"],
            "updated": profile["updated"],
            "expires_at": profile.get("expires_at"),
            "last_validated": profile.get("last_validated"),
            "last_rotated": profile.get("last_rotated"),
        })
        verified = resolution_request_verify(self.db, "inc-np", "req-np", healthy=True, elapsed_seconds=1900, config={"v": 1})
        self.assertEqual(verified["reason"], "credential_changed")
        self.assertFalse(verified["plan_valid"])


if __name__ == "__main__":
    unittest.main()
