"""Integration management, credential profiles, diagnostics, and CLI safety."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from cryptography.fernet import Fernet

from resolver.application.use_cases.connection_diagnostics import connection_diagnostics_run, ssh_enroll_host_key
from resolver.application.use_cases.credential_manager import (
    credential_manager_add,
    credential_manager_export,
    credential_manager_list,
    credential_manager_migrate_legacy,
)
from resolver.application.use_cases.credential_recommendations import credential_recommendations
from resolver.application.use_cases.credential_rotation import (
    credential_rotation_activate,
    credential_rotation_rollback,
    credential_rotation_stage,
)
from resolver.application.use_cases.integration_management import (
    integration_management_catalog,
    integration_management_save,
    integration_management_test,
)
from resolver.application.use_cases.integration_onboarding import integration_onboarding_advance, integration_onboarding_start
from resolver.application.use_cases.jira_integration_config import jira_connection_test
from resolver.domain.credentials.profiles import credential_browser_secret_entry_allowed
from resolver.domain.integrations.health import integration_health_explain
from resolver.infrastructure.persistence.integration_management_store import IntegrationManagementStore
from resolver.infrastructure.persistence import workspace_store as _workspace_store_bind  # noqa: F401
from resolver.infrastructure.secrets.secret_providers import SecretProviderError, credential_master_key
from resolver.presentation.cli.credentials_cli import main as credentials_main


class IntegrationManagementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "mgmt.db")
        self.key = Fernet.generate_key().decode("ascii")
        self._env = {
            key: os.environ.get(key)
            for key in (
                "INFRAOPS_CREDENTIAL_KEY",
                "INFRAOPS_CREDENTIAL_ENTRY_MODE",
                "INFRAOPS_BROWSER_SECRET_ENTRY",
                "INFRAOPS_AGENT_DATABASE",
            )
        }
        os.environ["INFRAOPS_CREDENTIAL_KEY"] = self.key
        os.environ["INFRAOPS_CREDENTIAL_ENTRY_MODE"] = "LOCAL_SECURE"
        os.environ.pop("INFRAOPS_BROWSER_SECRET_ENTRY", None)
        IntegrationManagementStore(self.db)

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def _add(self, profile_id="jira-token", owner="alice", **extra):
        payload = {
            "id": profile_id,
            "display_name": profile_id,
            "credential_type": "api_token",
            "secret_provider": "encrypted_local",
            "allowed_integrations": extra.pop("allowed_integrations", ["jira"]),
            "environment": extra.pop("environment", "lab"),
            **extra,
        }
        return credential_manager_add(self.db, payload, actor=owner, role="admin", secret="synthetic-token", source="cli")

    def test_catalog_does_not_claim_missing_adapters(self):
        catalog = {row["id"]: row for row in integration_management_catalog()["integrations"]}
        self.assertTrue(catalog["jira"]["supported"])
        self.assertFalse(catalog["smtp"]["supported"])
        self.assertFalse(catalog["starlink"]["supported"])
        self.assertEqual(catalog["alertmanager"]["unsupported_reason"], "no_working_adapter")

    def test_credential_api_never_returns_secret(self):
        created = self._add()
        blob = json.dumps(created)
        self.assertNotIn("synthetic-token", blob)
        listed = credential_manager_list(self.db, actor="alice", role="admin")
        self.assertNotIn("synthetic-token", json.dumps(listed))
        exported = credential_manager_export(self.db, actor="alice", role="admin")
        self.assertFalse(exported["secrets_included"])
        self.assertNotIn("synthetic-token", json.dumps(exported))

    def test_browser_secret_entry_disabled_by_default(self):
        self.assertFalse(credential_browser_secret_entry_allowed())
        with self.assertRaises(PermissionError):
            credential_manager_add(
                self.db,
                {"id": "ui-secret", "display_name": "ui", "credential_type": "api_token", "secret_provider": "encrypted_local"},
                actor="alice",
                role="admin",
                secret="nope",
                source="browser",
            )

    def test_missing_master_key_fails_closed(self):
        os.environ.pop("INFRAOPS_CREDENTIAL_KEY", None)
        os.environ.pop("INFRAOPS_CREDENTIAL_KEY_FILE", None)
        with self.assertRaises(SecretProviderError):
            credential_master_key()
        os.environ["INFRAOPS_CREDENTIAL_KEY"] = self.key

    def test_scope_isolation_and_reuse(self):
        self._add("shared", allowed_integrations=["jira", "ssh"], environment="lab")
        saved = integration_management_save(
            self.db,
            {"id": "jira-1", "integration_type": "jira", "display_name": "Jira", "endpoint": "https://example.atlassian.net", "credential_profile": "shared", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        self.assertEqual(saved["credential_profile"], "shared")
        with self.assertRaises(PermissionError):
            integration_management_save(
                self.db,
                {"id": "ssh-1", "integration_type": "ssh", "endpoint": "ssh://host", "credential_profile": "shared", "environment": "prod"},
                actor="alice",
                role="admin",
                activate=True,
            )
        other = credential_manager_list(self.db, actor="bob", role="viewer")
        self.assertEqual(other["profiles"], [])

    def test_ssh_host_change_and_auth_failure(self):
        self._add("ssh-key", allowed_integrations=["ssh"], credential_type="ssh_private_key")
        integration_management_save(
            self.db,
            {"id": "ssh-1", "integration_type": "ssh", "endpoint": "ssh://dns1", "credential_profile": "ssh-key", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        unknown = integration_management_test(self.db, "ssh-1", observed={"host_fingerprint": "aaa", "tcp_ok": True, "auth_ok": True})
        self.assertEqual(unknown["state"], "CONFIGURATION_INVALID")
        ssh_enroll_host_key(self.db, "dns1", 22, "aaa", confirm=True, actor="alice")
        changed = integration_management_test(self.db, "ssh-1", observed={"host_fingerprint": "bbb", "tcp_ok": True, "auth_ok": True})
        self.assertEqual(changed["state"], "HOST_IDENTITY_CHANGED")
        self.assertFalse(changed["recommend_infrastructure_restart"])
        ssh_enroll_host_key(self.db, "dns1", 22, "aaa", confirm=True, actor="alice")
        bad_auth = integration_management_test(self.db, "ssh-1", observed={"host_fingerprint": "aaa", "tcp_ok": True, "handshake_ok": True, "auth_ok": False})
        self.assertEqual(bad_auth["state"], "AUTHENTICATION_FAILED")
        self.assertFalse(bad_auth["authentication_failure_marks_infrastructure_unavailable"])
        denied = integration_management_test(self.db, "ssh-1", observed={"host_fingerprint": "aaa", "tcp_ok": True, "auth_ok": True, "permission_ok": False})
        self.assertEqual(denied["state"], "AUTHORIZATION_FAILED")

    def test_jira_read_only_and_expired_token(self):
        class Client:
            def _read(self, path):
                if path.endswith("/myself"):
                    return {"accountId": "1"}
                return []
        summary = jira_connection_test(Client(), {"project": "OPS"})
        self.assertTrue(summary["authentication_successful"])
        self.assertFalse(summary["jira_issue_created"])
        self.assertTrue(summary["read_only"])
        self.assertFalse(summary["create_permission_available"])
        expired = integration_health_explain("CREDENTIAL_EXPIRED")
        self.assertIn("expired", expired["explanation"].lower())
        auth = integration_health_explain("AUTHENTICATION_FAILED")
        self.assertFalse(auth["recommend_infrastructure_restart"])

    def test_rotation_success_failure_and_rollback(self):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        expected = {"token": "synthetic-token"}

        class Probe(BaseHTTPRequestHandler):
            def do_GET(self):
                auth = self.headers.get("Authorization") or ""
                if self.path != "/rest/api/2/myself":
                    self.send_response(404)
                    self.end_headers()
                    return
                if auth == "Bearer " + expected["token"]:
                    body = b'{"accountId":"acct-rot","displayName":"rotator"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(401)
                    self.end_headers()
            def log_message(self, *_args):
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Probe)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.01), daemon=True)
        thread.start()
        def _stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.addCleanup(_stop)
        endpoint = "http://127.0.0.1:%d" % server.server_address[1]
        self._add("rot")
        integration_management_save(
            self.db,
            {"id": "jira-rot", "integration_type": "jira", "endpoint": endpoint, "credential_profile": "rot", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=True,
        )
        staged = credential_rotation_stage(self.db, "rot", "wrong-token", actor="alice", role="admin")
        self.assertTrue(staged["staged"])
        failed = credential_rotation_activate(self.db, "rot", staged["version"], actor="alice", role="admin")
        self.assertFalse(failed["activated"])
        self.assertEqual(IntegrationManagementStore(self.db).get_profile("rot")["version"], 1)
        expected["token"] = "new-token"
        staged_ok = credential_rotation_stage(self.db, "rot", "new-token", actor="alice", role="admin")
        activated = credential_rotation_activate(self.db, "rot", staged_ok["version"], actor="alice", role="admin")
        self.assertTrue(activated["activated"], activated)
        rolled = credential_rotation_rollback(self.db, "rot", actor="alice", role="admin")
        self.assertEqual(rolled["version"], 1)
        store = IntegrationManagementStore(self.db)
        profile = store.get_profile("rot")
        profile_record = dict(profile)
        store.save_profile({
            "id": "rot", "owner": profile["owner"], "metadata": profile, "provider": profile["secret_provider"],
            "secret_ref": profile["secret_ref"], "version": profile["version"], "state": "revoked",
            "created": profile["created"], "updated": profile["updated"],
        })
        with self.assertRaises(ValueError):
            credential_rotation_rollback(self.db, "rot", actor="alice", role="admin")

    def test_vault_unavailable_and_restart_persistence(self):
        os.environ.pop("INFRAOPS_VAULT_ADDR", None)
        with self.assertRaises(RuntimeError):
            credential_manager_add(
                self.db,
                {"id": "vaulted", "display_name": "vault", "credential_type": "api_token", "secret_provider": "vault", "secret_ref": "jira"},
                actor="alice",
                role="admin",
                secret=None,
                source="cli",
            )
        self._add("persist")
        again = credential_manager_list(self.db, actor="alice", role="admin")
        self.assertTrue(any(row["id"] == "persist" for row in again["profiles"]))

    def test_rotation_http_rejects_client_evidence_and_unavailable_validation(self):
        from resolver.presentation.api.integration_management import integration_management_http_dispatch
        class Headers(dict):
            def get_all(self, name):
                value = self.get(name)
                return [] if value is None else [value]
        class Identity:
            username = "alice"
            role = "admin"
            kind = "browser"
        import resolver.presentation.api.operations_workspace as workspace_api
        workspace_api.resolve_request_identity = lambda **kwargs: Identity()
        class Handler:
            path = "/operations-workspace/credentials/rotate"
            command = "POST"
            headers = Headers()
            def application_admin_authorized(self):
                return True
            def valid(self):
                return True
            def respond(self, status, body):
                self.status, self.body = status, json.loads(body)
        self._add("rot-http")
        staged = credential_rotation_stage(self.db, "rot-http", "staged-invalid", actor="alice", role="admin")
        for action in ("validate", "activate"):
            handler = Handler()
            integration_management_http_dispatch(handler, self.db, {"action": action, "id": "rot-http", "version": staged["version"], "observed": {"connected": True, "auth_ok": True}})
            self.assertEqual(handler.status, 400)
            self.assertEqual(handler.body["error"], "unexpected_rotation_field")
            integration_management_http_dispatch(handler, self.db, {"action": action, "id": "rot-http", "version": staged["version"]})
            self.assertNotEqual(handler.status, 503)
            self.assertFalse(handler.body.get("validated") is True and not handler.body.get("results"))
            self.assertNotIn("staged-invalid", json.dumps(handler.body))
        self.assertEqual(IntegrationManagementStore(self.db).get_profile("rot-http")["version"], 1)

    def test_onboarding_does_not_grant_recovery(self):
        started = integration_onboarding_start("jira")
        self.assertFalse(started["recovery_granted"])
        self._add("onboard", allowed_integrations=["jira"])
        draft = integration_onboarding_advance(
            self.db,
            {"step": 3, "id": "jira-onboard", "integration_type": "jira", "endpoint": "https://example.atlassian.net", "credential_profile": "onboard", "environment": "lab", "monitoring_enabled": True, "recovery_enabled": True},
            actor="alice",
            role="admin",
        )
        self.assertFalse(draft["recovery_granted"])
        self.assertTrue(draft["draft"]["draft"])
        self.assertFalse(draft["draft"]["recovery_enabled"])

    def test_cli_rejects_secret_arguments_and_lists_metadata(self):
        self.assertEqual(credentials_main(["add", "--id", "x", "--name", "x", "--type", "api_token", "--secret", "abc"]), 2)
        os.environ["INFRAOPS_AGENT_DATABASE"] = self.db
        secret_file = Path(self.tmp.name) / "secret.txt"
        secret_file.write_text("cli-secret\n", encoding="utf-8")
        self.assertEqual(credentials_main(["add", "--id", "cli1", "--name", "CLI", "--type", "api_token", "--secret-file", str(secret_file)]), 0)
        self.assertEqual(credentials_main(["list"]), 0)

    def test_legacy_migration_preserves_table(self):
        import sqlite3
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE integration_credentials (integration TEXT, device TEXT, ciphertext BLOB, PRIMARY KEY(integration, device))")
            db.execute("INSERT INTO integration_credentials VALUES ('jira','main',?)", (b"cipher",))
        result = credential_manager_migrate_legacy(self.db)
        self.assertTrue(result["legacy_table_preserved"])
        self.assertFalse(result["secrets_returned"])
        self.assertTrue(result["migrated"])

    def test_draft_can_be_diagnosed_without_claiming_health(self):
        self._add("draft-token", allowed_integrations=["jira"])
        draft = integration_management_save(
            self.db,
            {"id": "jira-draft", "integration_type": "jira", "endpoint": "https://example.atlassian.net", "credential_profile": "draft-token", "environment": "lab", "monitoring_enabled": True},
            actor="alice",
            role="admin",
            activate=False,
        )
        self.assertTrue(draft["draft"])
        result = integration_management_test(self.db, "jira-draft", observed=None)
        self.assertNotEqual(result["state"], "HEALTHY")
        self.assertFalse(result.get("jira_issue_created"))

    def test_recommendations_explain_without_rotating(self):
        self._add("expiring", expires_at=1)
        findings = credential_recommendations(self.db, now=10)
        self.assertFalse(findings["automatic_rotation"])
        self.assertTrue(findings["recommendations"])


if __name__ == "__main__":
    unittest.main()
