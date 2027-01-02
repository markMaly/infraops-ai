"""Isolated operations lifecycle through workspace events, Jira, recovery memory, and SSE."""
from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from resolver.application.use_cases.jira_history import jira_history_normalize_issue, jira_history_sync, jira_history_upsert
from resolver.application.use_cases.operations_workspace import operations_workspace_summary
from resolver.application.use_cases.recurring_problems import recurring_problem_detect
from resolver.application.use_cases.recovery_evidence import recovery_evidence_record
from resolver.application.use_cases.resolution_execution import resolution_request_begin, resolution_request_verify
from resolver.application.use_cases.workspace_events import workspace_publish_event, workspace_replay_events
from resolver.infrastructure.persistence.recovery_memory import (
    adaptive_memory_finalize,
    adaptive_recovery_migrate,
    adaptive_recovery_open_episode,
    adaptive_stability_observe,
    adaptive_stability_project,
)
from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema
from resolver.presentation.api.operations_workspace import operations_workspace_http_dispatch


NOW = 1_810_000_000.0


class _Headers(dict):
    def get_all(self, name):
        value = self.get(name)
        return [] if value is None else [value]


class OperationsWorkspaceLifecycleE2E(unittest.TestCase):
    def test_alert_to_workspace_lifecycle_with_relapse_and_restart(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "life.db")
        os.environ["INFRAOPS_JIRA_ENABLED"] = "1"
        workspace_ensure_schema(db)
        adaptive_recovery_migrate(db, NOW)
        workspace_publish_event(db, "incident.history_indexed", "inc-dns", {"phase": "detected"}, now=NOW)
        issue = jira_history_normalize_issue({"key": "OPS-9", "fields": {"summary": "DNS", "status": {"name": "Open"}, "updated": "2026-12-30T10:00:00.000+0000", "labels": ["dns"]}})
        jira_history_upsert(db, "OPS", issue, now=NOW)

        class Client:
            def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
                return {"issues": [{"key": "OPS-9", "fields": {"summary": "DNS", "status": {"name": "Done"}, "updated": "2026-12-31T10:00:00.000+0000", "labels": ["dns"]}}], "isLast": True}

        synced = jira_history_sync(db, Client(), "OPS", now=NOW + 1)
        self.assertTrue(synced["ok"])
        identity = {"site": "lab", "device": "dns1", "service": "dns", "enrollment_digest": "a" * 64, "action_id": "linux_service_start", "dispatch_id": "disp-1", "environment": "lab", "target_identity": "dns1"}
        adaptive_recovery_open_episode(db, {"incident": "inc-dns", "generation": 1, "fingerprint": "dns", "dispatch_id": "disp-1", "verification_result": "independent"}, identity, NOW + 2, NOW + 2)
        sample = {
            "status": "healthy", "sample_time": NOW + 302, "source": "probe", "incident": "inc-dns", "generation": 1,
            "site": "lab", "environment": "lab", "target_identity": "dns1", "enrollment_digest": "a" * 64,
            "action_id": "linux_service_start", "dispatch_id": "disp-1", "recovery_episode": "inc-dns:1",
        }
        adaptive_stability_observe(db, "inc-dns", 1, "m5", sample, NOW + 302)
        relapsed = dict(sample, status="unhealthy", sample_time=NOW + 1802)
        self.assertEqual(adaptive_stability_observe(db, "inc-dns", 1, "m30", relapsed, NOW + 1802)["projection"], "relapsed")
        later = dict(sample, sample_time=NOW + 1900)
        self.assertEqual(adaptive_stability_observe(db, "inc-dns", 1, "m30", later, NOW + 1900)["projection"], "relapsed")
        self.assertEqual(adaptive_memory_finalize(db, "inc-dns", 1, "VERIFIED_SUCCESS", 1800, NOW + 1900)["reason"], "relapse_preserved")
        adaptive_recovery_open_episode(db, {"incident": "inc-dns", "generation": 2, "fingerprint": "dns", "dispatch_id": "disp-2", "verification_result": "independent"}, {**identity, "dispatch_id": "disp-2"}, NOW + 2000, NOW + 2000)
        recovery_evidence_record(db, {"id": "exp-1", "fingerprint": "dns", "incident": "inc-dns", "generation": 2, "verification_result": "UNVERIFIED"})
        resolution_request_begin(db, "inc-dns", "req-1", config={"v": 1})
        pending = resolution_request_verify(db, "inc-dns", "req-1", healthy=True, elapsed_seconds=10)
        self.assertEqual(pending["reason"], "stability_pending")
        summary = operations_workspace_summary(db, user_id="alice", environment="lab", now=NOW + 2001)
        self.assertFalse(summary["production_go"])
        self.assertEqual(summary["adaptive_recovery_default"], "DISABLED")
        events = workspace_replay_events(db)
        self.assertTrue(events)
        import resolver.presentation.api.operations_workspace as workspace_api
        class Identity:
            username = "alice"
            role = "admin"
            kind = "browser"
        workspace_api.resolve_request_identity = lambda **kwargs: Identity()
        class Handler:
            path = "/operations-workspace/events?hold_seconds=0&environment=lab"
            command = "GET"
            headers = _Headers()
            def application_admin_authorized(self):
                return True
            def valid(self):
                return True
            def send_response(self, status):
                self.status = status
            def send_header(self, *_args):
                return
            def end_headers(self):
                return
            class WFile:
                def write(self, _data):
                    return
                def flush(self):
                    return
            wfile = WFile()
        handler = Handler()
        self.assertTrue(operations_workspace_http_dispatch(handler, db))
        self.assertEqual(handler.status, 200)
        restarted = operations_workspace_summary(db, user_id="alice", environment="lab")
        self.assertEqual(restarted["preferences"]["preferences"]["user_id"], "alice")
        self.assertGreaterEqual(len(workspace_replay_events(db)), len(events))


if __name__ == "__main__":
    unittest.main()
