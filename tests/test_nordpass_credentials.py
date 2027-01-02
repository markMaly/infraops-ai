"""NordPass credential provider acceptance checks with a synthetic CLI."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from resolver.application.use_cases.credential_manager import credential_manager_resolve_secret
from resolver.application.use_cases.integration_management import integration_management_save
from resolver.application.use_cases.nordpass_credentials import (
    nordpass_compatible_profiles,
    nordpass_credentials_bind,
    nordpass_credentials_enroll,
    nordpass_credentials_failure_group,
    nordpass_credentials_provision,
    nordpass_credentials_refresh_metadata,
    nordpass_credentials_status,
    nordpass_credentials_validate,
)
from resolver.domain.credentials.credential_health import credential_health_classify
from resolver.infrastructure.persistence.integration_management_store import IntegrationManagementStore
from resolver.infrastructure.persistence import workspace_store as _workspace_store_bind  # noqa: F401
from resolver.infrastructure.secrets.nordpass_provider import NordPassProviderError, nordpass_run


ITEM = "550e8400-e29b-41d4-a716-446655440000"
ITEM_DUP = "550e8400-e29b-41d4-a716-446655440001"
SECRET = "synthetic-nordpass-token"


class NordPassCredentialTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "mgmt.db")
        self.state = self.root / "np-state.json"
        self.cli = self.root / "np"
        source = Path(__file__).with_name("fake_nordpass_cli.py").read_text(encoding="utf-8")
        self.cli.write_text(source, encoding="utf-8")
        self.cli.chmod(0o755)
        self.secrets = self.root / "secrets"
        self.secrets.mkdir()
        self._env = {
            key: os.environ.get(key)
            for key in (
                "INFRAOPS_NORDPASS_CLI",
                "INFRAOPS_NORDPASS_ALLOW_TEST_CLI",
                "INFRAOPS_NORDPASS_FAKE_STATE",
                "INFRAOPS_NORDPASS_ACCOUNT",
                "INFRAOPS_NORDPASS_FOLDER",
                "INFRAOPS_NORDPASS_MODE",
                "INFRAOPS_SECRET_DIR",
                "INFRAOPS_CREDENTIAL_ENTRY_MODE",
            )
        }
        os.environ["INFRAOPS_NORDPASS_CLI"] = str(self.cli)
        os.environ["INFRAOPS_NORDPASS_ALLOW_TEST_CLI"] = "1"
        os.environ["INFRAOPS_NORDPASS_FAKE_STATE"] = str(self.state)
        os.environ["INFRAOPS_NORDPASS_ACCOUNT"] = "infraops@example.invalid"
        os.environ["INFRAOPS_NORDPASS_FOLDER"] = "InfraOps"
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_DIRECT"
        os.environ["INFRAOPS_SECRET_DIR"] = str(self.secrets)
        os.environ["INFRAOPS_CREDENTIAL_ENTRY_MODE"] = "LOCAL_SECURE"
        self._write_state(signed_in=True, locked=False)
        IntegrationManagementStore(self.db)

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def _write_state(self, **extra):
        payload = {
            "signed_in": True,
            "locked": False,
            "account": "infraops@example.invalid",
            "items": [
                {"id": ITEM, "title": "Jira", "type": "password", "folder": "InfraOps", "password": SECRET, "updated": "1"},
                {"id": ITEM_DUP, "title": "Jira", "type": "password", "folder": "Personal", "password": "other-secret", "updated": "1"},
            ],
        }
        payload.update(extra)
        self.state.write_text(json.dumps(payload), encoding="utf-8")

    def _enroll(self, profile_id="jira-np"):
        return nordpass_credentials_enroll(
            self.db,
            {
                "id": profile_id,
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

    def test_missing_cli_and_unavailable_provider(self):
        os.environ["INFRAOPS_NORDPASS_CLI"] = str(self.root / "missing-np")
        status = nordpass_credentials_validate(self.db, actor="alice")
        self.assertFalse(status["cli_available"])
        self.assertFalse(status["unattended_direct_supported"])
        self.assertEqual(credential_health_classify("nordpass_cli_unavailable")["state"], "CLI_UNAVAILABLE")
        self.assertFalse(credential_health_classify("VAULT_LOCKED")["recommend_infrastructure_restart"])

    def test_locked_vault_and_expired_session(self):
        self._write_state(locked=True)
        status = nordpass_credentials_validate(self.db, actor="alice")
        self.assertTrue(status["vault_locked"])
        self._write_state(signed_in=False)
        status = nordpass_credentials_validate(self.db, actor="alice")
        self.assertTrue(status["session_expired"])

    def test_direct_resolution_uses_stable_id_not_title(self):
        enrolled = self._enroll()
        self.assertNotIn(SECRET, json.dumps(enrolled))
        resolved = credential_manager_resolve_secret(self.db, "jira-np")
        self.assertEqual(resolved, SECRET.encode("utf-8"))
        self._write_state(items=[
            {"id": ITEM, "title": "Renamed Jira", "type": "password", "folder": "InfraOps", "password": SECRET, "updated": "2"},
            {"id": ITEM_DUP, "title": "Jira", "type": "password", "folder": "InfraOps", "password": "other-secret", "updated": "2"},
        ])
        self.assertEqual(credential_manager_resolve_secret(self.db, "jira-np"), SECRET.encode("utf-8"))
        refreshed = nordpass_credentials_refresh_metadata(self.db, actor="alice")
        self.assertEqual(refreshed["items"][0]["title"], "Renamed Jira")
        self.assertTrue(refreshed["unrelated_items_omitted"])
        self.assertNotIn(SECRET, json.dumps(refreshed))

    def test_wrong_account_missing_item_and_unauthorized_folder(self):
        self._enroll()
        self._write_state(account="someone-else@example.invalid")
        with self.assertRaises(RuntimeError):
            credential_manager_resolve_secret(self.db, "jira-np")
        self._write_state(items=[])
        with self.assertRaises(RuntimeError):
            credential_manager_resolve_secret(self.db, "jira-np")
        self._write_state()
        with self.assertRaises(PermissionError):
            nordpass_credentials_enroll(
                self.db,
                {"id": "personal", "credential_type": "api_token", "nordpass_item_id": ITEM_DUP, "nordpass_account": "infraops@example.invalid"},
                actor="alice",
                role="admin",
            )

    def test_provisioned_mode_survives_restart_simulation(self):
        self._enroll()
        os.environ["INFRAOPS_NORDPASS_MODE"] = "NORDPASS_PROVISIONED"
        provisioned = nordpass_credentials_provision(self.db, "jira-np", actor="alice", role="admin")
        self.assertTrue(provisioned["provisioned"])
        self.assertFalse(provisioned["automatic_synchronization"])
        self.assertNotIn(SECRET, json.dumps(provisioned))
        self._write_state(signed_in=False, locked=True)
        os.environ.pop("INFRAOPS_NORDPASS_CLI", None)
        self.assertEqual(credential_manager_resolve_secret(self.db, "jira-np"), SECRET.encode("utf-8"))
        restarted = self.secrets / ITEM
        self.assertTrue(restarted.is_file())
        self.assertEqual(restarted.stat().st_mode & 0o777, 0o600)

    def test_shared_binding_and_failure_grouping(self):
        self._enroll()
        for ident in ("jira-a", "jira-b"):
            integration_management_save(
                self.db,
                {"id": ident, "integration_type": "jira", "endpoint": "https://example.atlassian.net", "credential_profile": "jira-np", "environment": "lab", "monitoring_enabled": True},
                actor="alice",
                role="admin",
                activate=True,
            )
        compatible = nordpass_compatible_profiles(self.db, integration_type="jira", environment="lab", role="admin")
        self.assertFalse(compatible["automatic_credential_attempts"])
        self.assertEqual(compatible["profiles"][0]["id"], "jira-np")
        store = IntegrationManagementStore(self.db)
        store.record_diagnostic("jira-a", "AUTHENTICATION_FAILED", {"state": "AUTHENTICATION_FAILED"})
        store.record_diagnostic("jira-b", "AUTHENTICATION_FAILED", {"state": "AUTHENTICATION_FAILED"})
        grouped = nordpass_credentials_failure_group(self.db)
        self.assertEqual(len(grouped["groups"]), 1)
        self.assertEqual(grouped["groups"][0]["affected_count"], 2)
        self.assertFalse(grouped["groups"][0]["recommend_infrastructure_restart"])
        self.assertIn("NordPass credential is unavailable", grouped["groups"][0]["explanation"])
        rebound = nordpass_credentials_bind(
            self.db,
            {"profile_id": "jira-np", "integration_id": "jira-a", "integration_type": "jira", "environment": "lab"},
            actor="alice",
            role="admin",
        )
        self.assertTrue(rebound["bound"])

    def test_cli_rejects_secret_arguments_and_unlisted_commands(self):
        with self.assertRaises(NordPassProviderError):
            nordpass_run(["unlock", "--password", "nope"])
        blob = json.dumps(nordpass_credentials_status(self.db))
        self.assertNotIn(SECRET, blob)
        self.assertNotIn("Master", blob)


if __name__ == "__main__":
    unittest.main()
