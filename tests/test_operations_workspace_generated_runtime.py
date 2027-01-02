"""Generated-runtime wiring for the operations workspace."""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_upgrade():
    spec = importlib.util.spec_from_file_location("upgrade_v238_workspace", ROOT / "upgrades" / "upgrade-infraops-v238.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Headers(dict):
    def get_all(self, name):
        value = self.get(name)
        return [] if value is None else [value]


class OperationsWorkspaceGeneratedRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upgrade = _load_upgrade()
        cls.block = cls.upgrade._intelligent_infrastructure_modules()

    def test_flatten_contains_workspace_entrypoints(self):
        for symbol in (
            "operations_workspace_summary",
            "operations_workspace_http_dispatch",
            "workspace_chat_answer",
            "jira_history_sync",
            "user_preferences_put",
            "resolution_rank_candidates",
            "credential_manager_list",
            "integration_management_http_dispatch",
            "integration_management_catalog",
        ):
            self.assertIn("def " + symbol, self.block)
        self.assertEqual(self.block.count("def workspace_sqlite("), 1)
        self.assertEqual(self.block.count("def _query("), 1)
        for symbol in (
            "nordpass_folder_metadata",
            "nordpass_item_metadata",
            "nordpass_provider_status",
            "nordpass_read_field",
            "nordpass_runtime_mode",
        ):
            self.assertEqual(self.block.count("def " + symbol + "("), 1)

    def test_generated_agent_exposes_workspace_routes(self):
        from scripts.release_agent_artifact import generate_release_agent_v2381
        agent = generate_release_agent_v2381()["agent"].decode("utf-8")
        self.assertIn("/operations-workspace", agent)
        self.assertIn("operations_workspace_http_dispatch", agent)
        self.assertIn("workspace_chat_answer", agent)
        self.assertIn("production_go", agent)
        self.assertNotIn("INFRAOPS_ADAPTIVE_RECOVERY_MODE', 'ENFORCED'", agent)

    def test_flattened_summary_uses_runtime_incidents(self):
        ns = {"DB": None}
        # Prior flatten dependencies used by workspace modules.
        for name in (
            "rbac",
            "event_timeline",
            "domain/contracts/events",
            "domain/contracts/observation_clock",
            "domain/dependencies/model",
            "domain/dependencies/evaluation",
        ):
            exec(self.upgrade._load(name), ns)
        exec(self.block, ns)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "rt.db")
        ns["DB"] = db
        for factory in (ns["workspace_sqlite"], ns["integration_management_sqlite"]):
            with factory(db) as owned, owned:
                owned.execute("CREATE TABLE IF NOT EXISTS ownership_check(value TEXT)")
                owned.execute("INSERT INTO ownership_check VALUES ('committed')")
            with self.assertRaises(sqlite3.ProgrammingError):
                owned.execute("SELECT 1")
            with self.assertRaisesRegex(RuntimeError, "rollback"):
                with factory(db) as failed, failed:
                    failed.execute("INSERT INTO ownership_check VALUES ('rolled back')")
                    raise RuntimeError("rollback")
            with self.assertRaises(sqlite3.ProgrammingError):
                failed.execute("SELECT 1")
            with factory(db) as reopened:
                self.assertEqual(reopened.execute("SELECT COUNT(*) FROM ownership_check WHERE value='rolled back'").fetchone()[0], 0)
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("CREATE TABLE incidents(id TEXT, event TEXT, state TEXT, created REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)")
            conn.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                ("inc-1", json.dumps({"labels": {"alertname": "DNS down", "service": "dns", "severity": "critical"}}), "firing", time.time(), time.time(), "s", "", ""),
            )
        summary = ns["operations_workspace_summary"](db, user_id="alice")
        self.assertGreaterEqual(summary["active_incidents"], 1)
        self.assertFalse(summary["invented_history"])
        self.assertEqual(summary["adaptive_recovery_default"], "DISABLED")
        reply = ns["workspace_chat_answer"]("Čo sa pokazilo?", "s", database=db, user_id="alice")
        self.assertIsInstance(reply, str)

    def test_flattened_jira_state_does_not_regress(self):
        ns = {}
        for name in (
            "rbac", "event_timeline", "domain/contracts/events",
            "domain/contracts/observation_clock", "domain/dependencies/model", "domain/dependencies/evaluation",
        ):
            exec(self.upgrade._load(name), ns)
        exec(self.block, ns)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "jira.db")
        for status, updated in (("Open", "2026-01-01T10:00:00+0000"), ("Done", "2026-01-02T10:00:00+0000"), ("Open", "2026-01-01T10:00:00+0000")):
            issue = {"key": "OPS-1", "fields": {"summary": "DNS", "status": {"name": status}, "updated": updated}}
            ns["jira_history_upsert"](db, "OPS", ns["jira_history_normalize_issue"](issue))
        with closing(sqlite3.connect(db)) as conn:
            self.assertEqual(conn.execute("SELECT status,outcome_state FROM jira_history_issues").fetchone(), ("Done", "ticket_closed"))

    def test_http_dispatch_requires_auth_and_ignores_client_authorization(self):
        ns = {}
        for name in (
            "rbac",
            "event_timeline",
            "domain/contracts/events",
            "domain/contracts/observation_clock",
            "domain/dependencies/model",
            "domain/dependencies/evaluation",
        ):
            exec(self.upgrade._load(name), ns)
        exec(self.block, ns)

        class Handler:
            def __init__(self, path, command="GET", authorized=False):
                self.path = path
                self.command = command
                self.headers = _Headers()
                self.status = None
                self.body = None
                self._authorized = authorized
            def application_admin_authorized(self):
                return self._authorized
            def respond(self, status, body):
                self.status = status
                self.body = body
            def valid(self):
                return True

        class _Identity:
            username = "alice"
            role = "admin"
            kind = "browser"
        ns["resolve_request_identity"] = lambda **kwargs: _Identity()

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "http.db")
        denied = Handler("/operations-workspace", authorized=False)
        self.assertTrue(ns["operations_workspace_http_dispatch"](denied, db))
        self.assertEqual(denied.status, 403)
        allowed = Handler("/operations-workspace/actions/execute", command="POST", authorized=True)
        ns["operations_workspace_http_dispatch"](
            allowed,
            db,
            {"action": {"id": "restart_container", "state_changing": True, "available": True}, "authorized": True, "risk": "low", "mode": "SIMPLE"},
        )
        self.assertIn(allowed.status, (403, 409))
        payload = json.loads(allowed.body)
        self.assertFalse(payload.get("allowed", False))
        self.assertFalse(payload.get("frontend_authorization_trusted", True))
        denied_integrations = Handler("/operations-workspace/integrations", authorized=False)
        self.assertTrue(ns["operations_workspace_http_dispatch"](denied_integrations, db))
        self.assertEqual(denied_integrations.status, 403)
        catalog = Handler("/operations-workspace/integrations/catalog", authorized=True)
        self.assertTrue(ns["operations_workspace_http_dispatch"](catalog, db))
        self.assertEqual(catalog.status, 200)
        catalog_payload = json.loads(catalog.body)
        self.assertFalse(catalog_payload.get("secrets_returned", True))
        self.assertTrue(any(row["id"] == "jira" and row["supported"] for row in catalog_payload["integrations"]))
        self.assertTrue(any(row["id"] == "smtp" and not row["supported"] for row in catalog_payload["integrations"]))
        credentials = Handler("/operations-workspace/credentials", authorized=True)
        self.assertTrue(ns["operations_workspace_http_dispatch"](credentials, db))
        self.assertEqual(credentials.status, 200)
        credential_payload = json.loads(credentials.body)
        self.assertFalse(credential_payload.get("secrets_returned", True))
        self.assertEqual(credential_payload.get("entry_mode"), "LOCAL_SECURE")
        self.assertNotIn("password", json.dumps(credential_payload).lower())
        for action in ("validate", "activate"):
            rotation = Handler("/operations-workspace/credentials/rotate", command="POST", authorized=True)
            ns["operations_workspace_http_dispatch"](rotation, db, {"action": action, "id": "missing", "version": 2, "observed": {"connected": True}})
            self.assertEqual(rotation.status, 400)
            ns["operations_workspace_http_dispatch"](rotation, db, {"action": action, "id": "missing", "version": 2})
            self.assertIn(rotation.status, (400, 404))
            self.assertNotEqual(json.loads(rotation.body).get("validated"), True)
            self.assertNotIn("synthetic", json.dumps(json.loads(rotation.body)).lower())


if __name__ == "__main__":
    unittest.main()
