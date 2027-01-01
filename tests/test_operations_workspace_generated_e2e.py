"""Generated-runtime lifecycle from alert through live workspace update."""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_830_000_000.0


def _load_upgrade():
    spec = importlib.util.spec_from_file_location("upgrade_v238_e2e", ROOT / "upgrades" / "upgrade-infraops-v238.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Headers(dict):
    def get_all(self, name):
        value = self.get(name)
        return [] if value is None else [value]


class GeneratedRuntimeLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.upgrade = _load_upgrade()
        cls.block = cls.upgrade._intelligent_infrastructure_modules()

    def _runtime(self):
        ns = {"DB": None}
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
        return ns

    def test_generated_runtime_alert_to_workspace_with_relapse_restart_and_revocation(self):
        ns = self._runtime()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "generated-e2e.db")
        os.environ["INFRAOPS_JIRA_ENABLED"] = "1"
        ns["workspace_ensure_schema"](db)
        ns["adaptive_recovery_migrate"](db, NOW)
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "CREATE TABLE incidents(id TEXT, event TEXT, state TEXT, created REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)"
            )
            conn.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                ("inc-dns", json.dumps({"labels": {"alertname": "DNS down", "service": "dns", "environment": "lab", "site": "lab"}}), "firing", NOW, NOW, "s", None, None),
            )
        ns["workspace_publish_event"](db, "incident.history_indexed", "inc-dns", {"phase": "detected", "environment": "lab"}, now=NOW, occurrence="alert")
        bus = ns["attach_workspace_event_bus"](db)
        self.assertIsNotNone(bus)
        ns["start_workspace_event_consumption"](db, bus)
        graph = {"nodes": [{"id": "dns", "label": "dns"}], "edges": []}
        if "dependency_graph_persist" in ns:
            try:
                ns["dependency_graph_persist"](db, graph)
            except Exception:
                pass
        issue = ns["jira_history_normalize_issue"]({"key": "OPS-11", "fields": {"summary": "DNS", "status": {"name": "Open"}, "updated": "2026-12-30T10:00:00.000+0000", "labels": ["dns"]}})
        ns["jira_history_upsert"](db, "OPS", issue, now=NOW)

        class Client:
            def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
                return {"issues": [{"key": "OPS-11", "fields": {"summary": "DNS", "status": {"name": "Done"}, "updated": "2026-12-31T10:00:00.000+0000", "labels": ["dns"]}}], "isLast": True}

        synced = ns["jira_history_sync"](db, Client(), "OPS", now=NOW + 1)
        self.assertTrue(synced["ok"])
        identity = {
            "site": "lab", "device": "dns1", "service": "dns", "enrollment_digest": "a" * 64,
            "action_id": "linux_service_start", "dispatch_id": "disp-1", "environment": "lab", "target_identity": "dns1",
        }
        ns["adaptive_recovery_open_episode"](
            db, {"incident": "inc-dns", "generation": 1, "fingerprint": "dns", "dispatch_id": "disp-1", "verification_result": "independent"},
            identity, NOW + 2, NOW + 2,
        )
        sample = {
            "status": "healthy", "sample_time": NOW + 302, "source": "probe", "incident": "inc-dns", "generation": 1,
            "recovery_episode": "inc-dns:1", "site": "lab", "environment": "lab", "target_identity": "dns1",
            "enrollment_digest": "a" * 64, "action_id": "linux_service_start", "dispatch_id": "disp-1",
        }
        verified = ns["adaptive_stability_observe"](db, "inc-dns", 1, "m5", sample, NOW + 302)
        self.assertEqual(verified["projection"], "verified")
        pending = ns["adaptive_stability_project"](db, "inc-dns", 1, NOW + 302)
        self.assertNotEqual(pending.get("state"), "VERIFIED_SUCCESS")
        relapsed = dict(sample, status="unhealthy", sample_time=NOW + 1802)
        self.assertEqual(ns["adaptive_stability_observe"](db, "inc-dns", 1, "m30", relapsed, NOW + 1802)["projection"], "relapsed")
        later = dict(sample, sample_time=NOW + 1900)
        self.assertEqual(ns["adaptive_stability_observe"](db, "inc-dns", 1, "m30", later, NOW + 1900)["projection"], "relapsed")
        self.assertEqual(ns["adaptive_memory_finalize"](db, "inc-dns", 1, "VERIFIED_SUCCESS", 1800, NOW + 1900)["reason"], "relapse_preserved")
        ns["adaptive_recovery_open_episode"](
            db, {"incident": "inc-dns", "generation": 2, "fingerprint": "dns", "dispatch_id": "disp-2", "verification_result": "independent"},
            {**identity, "dispatch_id": "disp-2"}, NOW + 2000, NOW + 2000,
        )
        next_sample = dict(sample, generation=2, recovery_episode="inc-dns:2", dispatch_id="disp-2", sample_time=NOW + 2302)
        self.assertEqual(ns["adaptive_stability_observe"](db, "inc-dns", 2, "m5", next_sample, NOW + 2302)["projection"], "verified")
        stable = dict(next_sample, sample_time=NOW + 3802)
        self.assertEqual(ns["adaptive_stability_observe"](db, "inc-dns", 2, "m30", stable, NOW + 3802)["projection"], "stable")
        projected = ns["adaptive_stability_project"](db, "inc-dns", 2, NOW + 3802)
        self.assertEqual(projected.get("state"), "VERIFIED_SUCCESS")
        finalized = ns["adaptive_memory_finalize"](db, "inc-dns", 2, "VERIFIED_SUCCESS", projected.get("stability_seconds"), NOW + 3802)
        self.assertTrue(finalized.get("updated") or finalized.get("outcome_state") == "VERIFIED_SUCCESS" or finalized.get("reason") in (None, "already_final"))
        ns["workspace_publish_event"](db, "resolution.verified", "inc-dns", {"generation": 2, "environment": "lab"}, now=NOW + 3803, occurrence="verified")
        replay = ns["workspace_publish_event"](db, "resolution.verified", "inc-dns", {"generation": 2, "environment": "lab"}, now=NOW + 3803, occurrence="verified")
        self.assertTrue(replay.get("duplicate"))
        summary = ns["operations_workspace_summary"](db, user_id="alice", environment="lab", now=NOW + 3804)
        self.assertFalse(summary["production_go"])
        self.assertEqual(summary["adaptive_recovery_default"], "DISABLED")
        events = ns["workspace_replay_events"](db)
        self.assertTrue(any(row["type"] == "jira.knowledge_synced" for row in events))
        self.assertTrue(any(row["type"] == "resolution.verified" for row in events))

        class Identity:
            username = "alice"
            role = "admin"
            kind = "browser"

        ns["resolve_request_identity"] = lambda **kwargs: Identity()

        class Handler:
            path = "/operations-workspace/events?hold_seconds=0&environment=lab"
            command = "GET"
            headers = _Headers()
            def __init__(self):
                self.status = None
                self.chunks = []
            def application_admin_authorized(self):
                return True
            def valid(self):
                return True
            def respond(self, status, body):
                self.status = status
                self.body = body
            def send_response(self, status):
                self.status = status
            def send_header(self, *_args):
                return
            def end_headers(self):
                return
            @property
            def wfile(self):
                return self
            def write(self, data):
                self.chunks.append(data)
            def flush(self):
                return

        handler = Handler()
        self.assertTrue(ns["operations_workspace_http_dispatch"](handler, db))
        self.assertEqual(handler.status, 200)
        blob = b"".join(handler.chunks).decode()
        self.assertIn("resolution.verified", blob)
        restarted = ns["operations_workspace_summary"](db, user_id="alice", environment="lab")
        self.assertEqual(restarted["preferences"]["preferences"]["user_id"], "alice")
        ns["resolve_request_identity"] = lambda **kwargs: None
        revoked = Handler()
        revoked.path = "/operations-workspace?environment=lab"
        self.assertTrue(ns["operations_workspace_http_dispatch"](revoked, db))
        self.assertEqual(revoked.status, 403)
        cfg = ns["adaptive_recovery_config"]()
        self.assertEqual(cfg["checkpoint_m5"], 300)
        self.assertEqual(cfg["checkpoint_m30"], 1800)


if __name__ == "__main__":
    unittest.main()
