"""Reliability gates for workspace isolation, rotation, events, Jira, and recovery evidence."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.fernet import Fernet

from resolver.application.use_cases.credential_manager import credential_manager_add
from resolver.application.use_cases.credential_rotation import (
    credential_rotation_activate,
    credential_rotation_stage,
    credential_rotation_validate,
)
from resolver.application.use_cases.integration_management import integration_management_save, integration_management_test
from resolver.application.use_cases.jira_history import jira_history_sync, jira_history_upsert, jira_history_normalize_issue
from resolver.application.use_cases.user_preferences import user_preferences_get, user_preferences_put
from resolver.application.use_cases.workspace_events import workspace_publish_event, workspace_replay_events
from resolver.infrastructure.persistence.integration_management_store import IntegrationManagementStore
from resolver.infrastructure.persistence.recovery_memory import (
    adaptive_recovery_migrate,
    adaptive_stability_observe,
    adaptive_stability_schedule,
)
from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema
from resolver.presentation.api.operations_workspace import operations_workspace_http_dispatch


NOW = 1_800_000_000.0


class _Headers(dict):
    def get_all(self, name):
        value = self.get(name)
        return [] if value is None else [value]


class _Identity:
    def __init__(self, username, role="admin"):
        self.username = username
        self.role = role
        self.kind = "browser"


class OperationsWorkspaceReliabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "rel.db")
        self.key = Fernet.generate_key().decode("ascii")
        self._env = {key: os.environ.get(key) for key in ("INFRAOPS_CREDENTIAL_KEY", "INFRAOPS_JIRA_ENABLED")}
        os.environ["INFRAOPS_CREDENTIAL_KEY"] = self.key
        os.environ["INFRAOPS_JIRA_ENABLED"] = "1"
        workspace_ensure_schema(self.db)
        IntegrationManagementStore(self.db)
        adaptive_recovery_migrate(self.db, NOW)
        import resolver.presentation.api.operations_workspace as workspace_api
        self.workspace_api = workspace_api
        self._identity = _Identity("alice")
        workspace_api.resolve_request_identity = lambda **kwargs: self._identity

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _handler(self, path, command="GET"):
        class Handler:
            def __init__(self):
                self.path = path
                self.command = command
                self.headers = _Headers()
                self.status = None
                self.body = None
            def application_admin_authorized(self):
                return True
            def valid(self):
                return True
            def respond(self, status, body):
                self.status, self.body = status, json.loads(body)
        return Handler()

    def test_two_users_do_not_share_preferences_or_fallback_identity(self):
        user_preferences_put(self.db, "alice", {"theme": "light", "mode": "ADVANCED"}, "lab")
        user_preferences_put(self.db, "bob", {"theme": "dark", "mode": "NOC"}, "prod")
        self._identity = _Identity("alice")
        handler = self._handler("/operations-workspace/preferences?environment=lab")
        operations_workspace_http_dispatch(handler, self.db)
        self.assertEqual(handler.status, 200)
        self.assertEqual(handler.body["preferences"]["theme"], "light")
        self._identity = _Identity("bob")
        handler = self._handler("/operations-workspace/preferences?environment=prod")
        operations_workspace_http_dispatch(handler, self.db)
        self.assertEqual(handler.body["preferences"]["theme"], "dark")
        self.workspace_api.resolve_request_identity = lambda **kwargs: None
        denied = self._handler("/operations-workspace/preferences?environment=lab")
        operations_workspace_http_dispatch(denied, self.db)
        self.assertEqual(denied.status, 403)
        self.assertEqual(denied.body["error"], "verified_identity_required")
        self.assertNotEqual(user_preferences_get(self.db, "alice", "lab")["preferences"]["theme"], "dark")

    def test_health_transition_replay_is_idempotent(self):
        first = workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW, occurrence="1")
        degraded = workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "DEGRADED"}, now=NOW + 1, occurrence="2")
        healthy = workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW + 2, occurrence="3")
        replay = workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW + 2, occurrence="3")
        self.assertFalse(first["duplicate"])
        self.assertFalse(degraded["duplicate"])
        self.assertFalse(healthy["duplicate"])
        self.assertTrue(replay["duplicate"])
        events = [row["payload"]["state"] for row in workspace_replay_events(self.db) if row["type"] == "integration.health_changed"]
        self.assertEqual(events, ["HEALTHY", "DEGRADED", "HEALTHY"])

    def test_observation_from_another_target_is_rejected(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "linux_service_start", NOW, NOW, identity={"enrollment_digest": "b" * 64, "dispatch_id": "d1", "environment": "lab"})
        rejected = adaptive_stability_observe(
            self.db, "inc", 1, "m5",
            {
                "status": "healthy", "sample_time": NOW + 300, "source": "probe", "incident": "inc", "generation": 1,
                "site": "malachov", "environment": "lab", "target_identity": "other", "enrollment_digest": "b" * 64,
                "action_id": "linux_service_start", "dispatch_id": "d1", "recovery_episode": "inc:1",
            },
            NOW + 300,
        )
        self.assertEqual(rejected["reason"], "observation_identity_mismatch")
        missing = adaptive_stability_observe(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW + 300}, NOW + 300)
        self.assertEqual(missing["reason"], "observation_identity_missing")

    def test_jira_expired_token_restarts_from_committed_boundary(self):
        class Client:
            def __init__(self):
                self.calls = []
            def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
                self.calls.append(next_page_token)
                if next_page_token == "expired":
                    raise RuntimeError("jira_page_token_expired")
                return {"issues": [{"key": "OPS-1", "fields": {"summary": "DNS", "status": {"name": "Open"}, "updated": "2026-12-30T10:00:00.000+0000"}}], "isLast": True}
        from resolver.application.use_cases.jira_history import _checkpoint_write
        _checkpoint_write(self.db, "OPS", updated_after="2026-12-01T00:00:00.000+0000", next_page_token="expired", last_status="incomplete")
        client = Client()
        result = jira_history_sync(self.db, client, "OPS")
        self.assertTrue(result["ok"], result)
        self.assertEqual(client.calls[0], "expired")
        self.assertIsNone(client.calls[1])

    def test_rotation_rejects_zero_targets_and_preserves_active_secret(self):
        credential_manager_add(
            self.db,
            {"id": "lonely", "display_name": "lonely", "credential_type": "api_token", "secret_provider": "encrypted_local", "allowed_integrations": ["jira"]},
            actor="alice", role="admin", secret="one", source="cli",
        )
        staged = credential_rotation_stage(self.db, "lonely", "two", actor="alice", role="admin")
        validated = credential_rotation_validate(self.db, "lonely", staged["version"])
        self.assertFalse(validated["validated"])
        self.assertEqual(validated["reason"], "zero_validated_targets")
        activated = credential_rotation_activate(self.db, "lonely", staged["version"], actor="alice", role="admin")
        self.assertFalse(activated["activated"])
        self.assertEqual(IntegrationManagementStore(self.db).get_profile("lonely")["version"], 1)


if __name__ == "__main__":
    unittest.main()
