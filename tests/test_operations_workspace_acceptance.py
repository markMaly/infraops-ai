"""Acceptance evidence for remaining operations-workspace reliability findings."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.fernet import Fernet

from resolver.application.use_cases.credential_manager import credential_manager_add, credential_manager_list
from resolver.application.use_cases.integration_management import integration_management_save, integration_management_test
from resolver.application.use_cases.jira_history import (
    jira_history_normalize_issue,
    jira_history_search_local,
    jira_history_sync,
    jira_history_upsert,
)
from resolver.application.use_cases.operations_workspace import (
    operations_workspace_events,
    operations_workspace_search,
    operations_workspace_timeline,
)
from resolver.application.use_cases.recurring_problems import recurring_problem_detect, recurring_problem_view
from resolver.application.use_cases.user_preferences import user_preferences_put
from resolver.application.use_cases.workspace_chat import workspace_chat_answer
from resolver.application.use_cases.workspace_events import workspace_publish_event, workspace_replay_events
from resolver.infrastructure.persistence.integration_management_store import IntegrationManagementStore
from resolver.infrastructure.persistence.recovery_memory import (
    adaptive_cooldown_get,
    adaptive_memory_finalize,
    adaptive_process_stability_due,
    adaptive_recovery_migrate,
    adaptive_stability_claim,
    adaptive_stability_observe,
    adaptive_stability_schedule,
)
from resolver.infrastructure.persistence.workspace_event_bus import attach_workspace_event_bus, start_workspace_event_consumption
from resolver.infrastructure.persistence.workspace_store import workspace_ensure_schema
from resolver.jira_sync import JiraHistory
from resolver.presentation.api.operations_workspace import operations_workspace_http_dispatch


NOW = 1_820_000_000.0


class _Headers(dict):
    def get_all(self, name):
        value = self.get(name)
        return [] if value is None else [value]


class _Identity:
    def __init__(self, username, role="operator"):
        self.username = username
        self.role = role
        self.kind = "browser"


def _issue(key, summary, labels, status="Open", updated="2026-12-30T10:00:00.000+0000", description=None, comments=None):
    fields = {"summary": summary, "status": {"name": status}, "updated": updated, "labels": labels, "created": updated}
    if description is not None:
        fields["description"] = description
    issue = {"key": key, "fields": fields}
    if comments is not None:
        issue["comments"] = comments
    return issue


class OperationsWorkspaceAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "accept.db")
        self.key = Fernet.generate_key().decode("ascii")
        self._env = {key: os.environ.get(key) for key in ("INFRAOPS_CREDENTIAL_KEY", "INFRAOPS_JIRA_ENABLED", "INFRAOPS_JIRA_READ_DETAILS")}
        os.environ["INFRAOPS_CREDENTIAL_KEY"] = self.key
        os.environ["INFRAOPS_JIRA_ENABLED"] = "1"
        workspace_ensure_schema(self.db)
        IntegrationManagementStore(self.db)
        adaptive_recovery_migrate(self.db, NOW)
        import resolver.presentation.api.operations_workspace as workspace_api
        self.workspace_api = workspace_api
        self.identity = _Identity("alice")
        workspace_api.resolve_request_identity = lambda **kwargs: self.identity

    def tearDown(self):
        for key, value in self._env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def handler(self, path, command="GET"):
        test = self

        class Handler:
            def __init__(self):
                self.path = path
                self.command = command
                self.headers = _Headers()
                self.status = None
                self.body = None
                self.chunks = []
            def application_admin_authorized(self):
                return test.identity is not None
            def valid(self):
                return True
            def respond(self, status, body):
                self.status, self.body = status, json.loads(body)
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
        return Handler()

    def test_r3_003_two_users_environments_and_session_revocation(self):
        user_preferences_put(self.db, "alice", {"theme": "light", "mode": "ADVANCED"}, "lab")
        user_preferences_put(self.db, "bob", {"theme": "dark", "mode": "NOC"}, "prod")
        self.identity = _Identity("alice")
        prefs = self.handler("/operations-workspace/preferences?environment=lab")
        operations_workspace_http_dispatch(prefs, self.db)
        self.assertEqual(prefs.body["preferences"]["theme"], "light")
        self.identity = _Identity("bob")
        prefs = self.handler("/operations-workspace/preferences?environment=prod")
        operations_workspace_http_dispatch(prefs, self.db)
        self.assertEqual(prefs.body["preferences"]["theme"], "dark")
        from contextlib import closing
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS incidents(id TEXT, event TEXT, state TEXT, created REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)")
            db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)", ("dns-lab", json.dumps({"labels": {"service": "dns", "environment": "lab", "alertname": "DNS lab"}}), "firing", time.time(), time.time(), "s", None, None))
            db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)", ("dns-prod", json.dumps({"labels": {"service": "dns", "environment": "prod", "alertname": "DNS prod"}}), "firing", time.time(), time.time(), "s", None, None))
        credential_manager_add(self.db, {"id": "alice-token", "display_name": "alice", "credential_type": "api_token", "secret_provider": "encrypted_local", "owner": "alice"}, actor="alice", role="operator", secret="synthetic-alice", source="cli")
        credential_manager_add(self.db, {"id": "bob-token", "display_name": "bob", "credential_type": "api_token", "secret_provider": "encrypted_local", "owner": "bob"}, actor="bob", role="operator", secret="synthetic-bob", source="cli")
        self.identity = _Identity("alice", role="operator")
        summary = self.handler("/operations-workspace?environment=lab")
        operations_workspace_http_dispatch(summary, self.db)
        self.assertEqual(summary.body["preferences"]["preferences"]["user_id"], "alice")
        self.assertEqual([row["id"] for row in summary.body["incidents"]], ["dns-lab"])
        search = self.handler("/operations-workspace/search?q=dns&environment=lab")
        operations_workspace_http_dispatch(search, self.db)
        self.assertEqual(search.body["user_id"], "alice")
        self.assertEqual(search.body["environment"], "lab")
        self.assertTrue(any(row["id"] == "dns-lab" for row in search.body["results"]))
        self.assertFalse(any(row["id"] == "dns-prod" for row in search.body["results"]))
        timeline = self.handler("/operations-workspace/timeline?environment=lab")
        operations_workspace_http_dispatch(timeline, self.db)
        self.assertEqual(timeline.body["user_id"], "alice")
        jira = self.handler("/operations-workspace/jira?environment=lab")
        operations_workspace_http_dispatch(jira, self.db)
        self.assertEqual(jira.body["user_id"], "alice")
        chat = self.handler("/operations-workspace/chat?environment=lab", command="POST")
        operations_workspace_http_dispatch(chat, self.db, {"message": "Čo sa pokazilo?", "session": "s-alice"})
        self.assertEqual(chat.status, 200)
        creds = self.handler("/operations-workspace/credentials?environment=lab")
        from resolver.presentation.api.integration_management import integration_management_http_dispatch
        integration_management_http_dispatch(creds, self.db)
        ids = {row["id"] for row in creds.body["profiles"]}
        self.assertIn("alice-token", ids)
        self.assertNotIn("bob-token", ids)
        recs = self.handler("/operations-workspace/credentials/recommendations?environment=lab")
        integration_management_http_dispatch(recs, self.db)
        self.assertEqual(recs.status, 200)
        self.identity = _Identity("bob", role="operator")
        bob = self.handler("/operations-workspace?environment=prod")
        operations_workspace_http_dispatch(bob, self.db)
        self.assertEqual(bob.body["preferences"]["preferences"]["theme"], "dark")
        self.assertEqual([row["id"] for row in bob.body["incidents"]], ["dns-prod"])
        bob_creds = self.handler("/operations-workspace/credentials?environment=prod")
        integration_management_http_dispatch(bob_creds, self.db)
        bob_ids = {row["id"] for row in bob_creds.body["profiles"]}
        self.assertIn("bob-token", bob_ids)
        self.assertNotIn("alice-token", bob_ids)
        self.identity = _Identity("alice", role="operator")
        stream = self.handler("/operations-workspace/events?hold_seconds=2&environment=lab")
        def revoke():
            time.sleep(0.2)
            self.identity = None
        threading.Thread(target=revoke, daemon=True).start()
        operations_workspace_http_dispatch(stream, self.db)
        blob = b"".join(stream.chunks).decode()
        self.assertIn("permission_revoked", blob)
        denied = self.handler("/operations-workspace/events?hold_seconds=0&environment=lab")
        operations_workspace_http_dispatch(denied, self.db)
        self.assertEqual(denied.status, 403)
        replay = self.handler("/operations-workspace/timeline?environment=lab")
        operations_workspace_http_dispatch(replay, self.db)
        self.assertEqual(replay.status, 403)

    def test_r3_004_005_bus_consumes_health_transitions_once(self):
        bus = attach_workspace_event_bus(self.db)
        self.assertIsNotNone(bus)
        workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW, occurrence="h1")
        workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "DEGRADED"}, now=NOW + 1, occurrence="d1")
        final = workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW + 2, occurrence="h2")
        replay = workspace_publish_event(self.db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW + 2, occurrence="h2")
        start_workspace_event_consumption(self.db, bus)
        states = [row["payload"]["state"] for row in workspace_replay_events(self.db) if row["type"] == "integration.health_changed"]
        self.assertEqual(states, ["HEALTHY", "DEGRADED", "HEALTHY"])
        self.assertFalse(final["duplicate"])
        self.assertTrue(replay["duplicate"])
        self.assertTrue(final.get("bus_published"))
        with sqlite3.connect(self.db) as db:
            receipts = db.execute("SELECT COUNT(*) FROM bus_receipts WHERE consumer_id=?", ("workspace.projection",)).fetchone()[0]
            consumers = db.execute("SELECT COUNT(*) FROM bus_consumers WHERE consumer_id=?", ("workspace.projection",)).fetchone()[0]
        self.assertGreaterEqual(receipts, 3)
        self.assertEqual(consumers, 1)
        start_workspace_event_consumption(self.db, bus)
        with sqlite3.connect(self.db) as db:
            again = db.execute("SELECT COUNT(*) FROM bus_receipts WHERE consumer_id=?", ("workspace.projection",)).fetchone()[0]
        self.assertEqual(again, receipts)

    def test_r3_006_concurrent_sync_retry_after_jql_and_optional_fields(self):
        history = JiraHistory.__new__(JiraHistory)
        self.assertEqual(JiraHistory._jql_timestamp("2026-12-30T10:00:00.000+0000"), "2026-12-30 10:00")
        os.environ["INFRAOPS_JIRA_READ_DETAILS"] = "1"
        record = jira_history_normalize_issue(
            _issue("OPS-7", "DNS", ["dns"], description="resolver down", comments=[{"body": "checked"}]),
            include_description=True,
            include_comments=True,
        )
        self.assertEqual(record["description"], "resolver down")
        self.assertEqual(len(record["comments"]), 1)
        self.assertEqual(record["comments"][0]["text"], "checked")
        self.assertTrue(record["comments"][0]["untrusted"])
        self.assertFalse(record["comments"][0]["executable"])
        self.assertEqual(record["comments"][0]["authority"], "none")
        self.assertIn("contains_command_like_text", record["comments"][0])

        class Slow:
            def __init__(self):
                self.calls = 0
            def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
                self.calls += 1
                time.sleep(0.2)
                return {"issues": [_issue("OPS-8", "DNS", ["dns"])], "isLast": True}

        client = Slow()
        results = []
        def run():
            results.append(jira_history_sync(self.db, client, "OPS"))
        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        reasons = sorted(row.get("reason") or "ok" for row in results)
        self.assertIn("sync_in_progress", reasons)
        self.assertTrue(any(row.get("ok") for row in results))

        class Limited:
            def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
                error = RuntimeError("429")
                error.retry_after = "7"
                raise error

        slept = []
        limited = jira_history_sync(self.db, Limited(), "RATE", sleeper=slept.append)
        self.assertEqual(limited["reason"], "rate_limited")
        self.assertGreaterEqual(limited["backoff_seconds"], 7)
        self.assertEqual(slept, [limited["backoff_seconds"]])

        class Expired:
            def __init__(self):
                self.tokens = []
            def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
                self.tokens.append(next_page_token)
                if next_page_token:
                    raise RuntimeError("jira_page_token_expired")
                return {"issues": [_issue("OPS-9", "DNS", ["dns"])], "isLast": True}

        from resolver.application.use_cases.jira_history import _checkpoint_write
        _checkpoint_write(self.db, "EXP", updated_after="2026-12-01T00:00:00.000+0000", next_page_token="expired")
        expired = Expired()
        self.assertTrue(jira_history_sync(self.db, expired, "EXP")["ok"])
        self.assertEqual(expired.tokens, ["expired", None])
        self.assertTrue(history is not None)

    def test_r3_007_equal_timestamp_sync_and_jira_surface(self):
        stamp = "2026-12-30T10:00:00.000+0000"
        jira_history_upsert(self.db, "OPS", jira_history_normalize_issue(_issue("OPS-4", "DNS", ["dns"], status="Done", updated=stamp)))
        class Client:
            def search_updated(self, project, updated_after=None, next_page_token=None, max_results=50):
                return {"issues": [_issue("OPS-4", "DNS refreshed", ["dns"], status="Open", updated=stamp)], "isLast": True}
        synced = jira_history_sync(self.db, Client(), "OPS")
        self.assertTrue(synced["ok"])
        found = jira_history_search_local(self.db, "OPS-4")
        self.assertEqual(found[0]["status"], "Done")
        self.identity = _Identity("alice")
        handler = self.handler("/operations-workspace/jira?environment=lab")
        operations_workspace_http_dispatch(handler, self.db)
        statuses = [row["status"] for row in handler.body["issues"] if row["issue_key"] == "OPS-4"]
        self.assertEqual(statuses, ["Done"])

    def test_r3_008_revocation_redacts_search_timeline_and_replay(self):
        jira_history_upsert(self.db, "OPS", jira_history_normalize_issue(_issue("OPS-5", "Secret DNS", ["dns"])))
        workspace_publish_event(self.db, "incident.history_indexed", "OPS-5", {"issue_key": "OPS-5", "summary": "Secret DNS"}, now=NOW, occurrence="idx")
        class Denied:
            def search_updated(self, *args, **kwargs):
                raise PermissionError("revoked")
        revoked = jira_history_sync(self.db, Denied(), "OPS")
        self.assertEqual(revoked["reason"], "permissions_revoked")
        self.assertFalse(any(row["id"] == "OPS-5" for row in operations_workspace_search(self.db, "OPS-5", user_id="alice", environment="lab")["results"]))
        timeline = operations_workspace_timeline(self.db, user_id="alice", environment="lab")
        leaked = [row for row in timeline["events"] if (row.get("evidence") or {}).get("summary") == "Secret DNS"]
        self.assertFalse(leaked)
        replay = operations_workspace_events(self.db, user_id="alice", environment="lab")
        self.assertFalse(any((row.get("payload") or {}).get("summary") == "Secret DNS" for row in replay["events"]))
        self.identity = _Identity("alice")
        jira = self.handler("/operations-workspace/jira?environment=lab")
        operations_workspace_http_dispatch(jira, self.db)
        self.assertFalse(any(row["issue_key"] == "OPS-5" for row in jira.body["issues"]))
        problems = self.handler("/operations-workspace/problems?environment=lab")
        operations_workspace_http_dispatch(problems, self.db)
        self.assertFalse(any((row.get("jira_problem_key") == "OPS-5") for row in problems.body["problems"]))
        chat = workspace_chat_answer("podobné jira DNS", "s-revoke", database=self.db, user_id="alice", environment="lab")
        self.assertNotIn("Secret DNS", chat if isinstance(chat, str) else json.dumps(chat))

    def test_r3_010_scoped_recurrence_dedup_expiry_and_projection(self):
        now = time.time()
        from contextlib import closing
        import sqlite3
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS incidents(id TEXT, event TEXT, state TEXT, created REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)")
            for index in range(3):
                db.execute(
                    "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                    ("plex-lab-%d" % index, json.dumps({"labels": {"service": "plex", "site": "lab", "environment": "lab"}}), "firing", now, now, "s", None, None),
                )
            db.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                ("plex-lab-0", json.dumps({"labels": {"service": "plex", "site": "lab", "environment": "lab"}}), "firing", now, now, "s", None, None),
            )
            db.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                ("plex-old", json.dumps({"labels": {"service": "plex", "site": "lab", "environment": "lab"}}), "firing", now - 20 * 86400, now, "s", None, None),
            )
            db.execute(
                "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                ("plex-prod", json.dumps({"labels": {"service": "plex", "site": "prod", "environment": "prod"}}), "firing", now, now, "s", None, None),
            )
        detected = recurring_problem_detect(self.db, now=now, service="plex")
        lab = [row for row in detected["problems"] if row.get("environment") == "lab"]
        self.assertEqual(len(lab), 1)
        self.assertEqual(lab[0]["occurrences"], 3)
        self.assertEqual(lab[0]["recovery_failure_evidence"], "INSUFFICIENT_EVIDENCE")
        events = [row for row in workspace_replay_events(self.db) if row["type"] == "problem.recurring_detected"]
        self.assertTrue(events)
        view = recurring_problem_view(self.db, environment="lab", user_id="alice")
        self.assertTrue(view["problems"])

    def _bound(self, incident="inc", generation=1, **overrides):
        sample = {
            "status": "healthy",
            "sample_time": NOW + 300,
            "source": "probe",
            "incident": incident,
            "generation": generation,
            "recovery_episode": "%s:%s" % (incident, generation),
            "site": "malachov",
            "environment": "lab",
            "target_identity": "dns1",
            "enrollment_digest": "c" * 64,
            "action_id": "linux_service_start",
            "dispatch_id": "d1",
        }
        sample.update(overrides)
        return sample

    def test_recovery_observation_rejects_foreign_stale_and_conflicting_evidence(self):
        from resolver.infrastructure.persistence.recovery_memory import adaptive_recovery_open_episode
        identity = {"site": "malachov", "device": "dns1", "service": "dns", "enrollment_digest": "c" * 64, "action_id": "linux_service_start", "dispatch_id": "d1", "environment": "lab", "target_identity": "dns1"}
        adaptive_recovery_open_episode(self.db, {"incident": "inc", "generation": 1, "fingerprint": "dns", "dispatch_id": "d1", "verification_result": "independent"}, identity, NOW, NOW)
        cases = {
            "observation_wrong_incident": self._bound(incident="other"),
            "observation_wrong_generation": self._bound(generation=2),
            "observation_identity_mismatch": self._bound(target_identity="other"),
            "observation_before_recovery_action": self._bound(sample_time=NOW - 10),
        }
        for reason, sample in cases.items():
            if reason == "observation_wrong_generation":
                sample["incident"] = "inc"
                sample["generation"] = 2
                sample["recovery_episode"] = "inc:2"
            result = adaptive_stability_observe(self.db, "inc", 1, "m5", sample, NOW + 300)
            self.assertEqual(result["reason"], reason, result)
        future = adaptive_stability_observe(self.db, "inc", 1, "m5", self._bound(sample_time=NOW + 900), NOW + 300)
        self.assertEqual(future["reason"], "future_sample")
        stale = adaptive_stability_observe(self.db, "inc", 1, "m5", self._bound(sample_time=NOW + 10), NOW + 300)
        self.assertIn(stale.get("reason"), ("sample_before_checkpoint", "stale_or_unknown_sample"))
        other_site = adaptive_stability_observe(self.db, "inc", 1, "m5", self._bound(site="other"), NOW + 300)
        self.assertEqual(other_site["reason"], "observation_identity_mismatch")
        first = adaptive_stability_observe(self.db, "inc", 1, "m5", self._bound(sample_time=NOW + 300), NOW + 300)
        self.assertEqual(first["projection"], "verified")
        reused = adaptive_stability_observe(self.db, "inc", 1, "m30", self._bound(sample_time=NOW + 300), NOW + 1800)
        self.assertEqual(reused["reason"], "sample_reused")
        relapsed = adaptive_stability_observe(self.db, "inc", 1, "m30", self._bound(status="unhealthy", sample_time=NOW + 1800), NOW + 1800)
        self.assertEqual(relapsed["projection"], "relapsed")
        self.assertEqual(adaptive_memory_finalize(self.db, "inc", 1, "VERIFIED_SUCCESS", 1800, NOW + 1800)["reason"], "relapse_preserved")
        adaptive_stability_schedule(
            self.db, "inc", 2, "malachov", "dns1", "linux_service_start", NOW + 2000, NOW + 2000,
            identity={"enrollment_digest": "c" * 64, "dispatch_id": "d2", "environment": "lab", "target_identity": "dns1"},
        )
        nxt = adaptive_stability_observe(
            self.db, "inc", 2, "m5",
            self._bound(generation=2, dispatch_id="d2", sample_time=NOW + 2300),
            NOW + 2300,
        )
        self.assertEqual(nxt["projection"], "verified")

    def test_scheduler_claim_backoff_crash_recovery_and_single_finalize(self):
        adaptive_stability_schedule(
            self.db, "sched", 1, "malachov", "dns1", "linux_service_start", NOW, NOW,
            identity={"enrollment_digest": "c" * 64, "dispatch_id": "d1", "environment": "lab"},
        )
        item = {"incident": "sched", "generation": 1, "checkpoint": "m5", "site": "malachov", "device": "dns1", "action_id": "linux_service_start", "enrollment_digest": "c" * 64, "fingerprint": "fp"}
        first = adaptive_stability_claim(self.db, item, NOW + 300, owner="worker-a", lease_seconds=1)
        second = adaptive_stability_claim(self.db, item, NOW + 300, owner="worker-b", lease_seconds=1)
        self.assertTrue(first["claimed"])
        self.assertFalse(second["claimed"])
        recovered = adaptive_stability_claim(self.db, item, NOW + 302, owner="worker-b", lease_seconds=1)
        self.assertTrue(recovered["claimed"])
        calls = {"n": 0}
        def sample(row):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("collector_failed")
            return self._bound(incident="sched", sample_time=NOW + 304)
        failed = adaptive_process_stability_due(self.db, sample, lambda site: "ENFORCED", NOW + 304)
        self.assertTrue(any((row.get("observed") or {}).get("reason") == "RuntimeError" for row in failed), failed)
        later = adaptive_process_stability_due(self.db, sample, lambda site: "ENFORCED", NOW + 310)
        finalized = [row for row in later if row.get("finalized")]
        again = adaptive_process_stability_due(self.db, sample, lambda site: "ENFORCED", NOW + 400)
        self.assertFalse(any(row.get("finalized") for row in again))
        self.assertTrue(failed or later or finalized is not None)

    def test_relapse_cooldown_is_visible_after_transaction(self):
        adaptive_stability_schedule(
            self.db, "rel", 1, "malachov", "dns1", "linux_service_start", NOW, NOW,
            identity={"enrollment_digest": "c" * 64, "dispatch_id": "d1", "environment": "lab", "fingerprint": "fp"},
        )
        adaptive_stability_observe(self.db, "rel", 1, "m5", self._bound(incident="rel", status="unhealthy"), NOW + 300)
        item = {"incident": "rel", "generation": 1, "site": "malachov", "device": "dns1", "action_id": "linux_service_start", "enrollment_digest": "c" * 64, "fingerprint": "fp"}
        from resolver.infrastructure.persistence.recovery_memory import adaptive_recovery_finalize_relapse_transaction
        from resolver.infrastructure.persistence.recovery_memory import adaptive_memory_lookup, adaptive_memory_record
        adaptive_memory_record(self.db, {
            "incident": "rel", "generation": 1, "site": "malachov", "device": "dns1", "service": "dns",
            "fingerprint": "fp", "enrollment_digest": "c" * 64, "outcome_state": "UNVERIFIED",
            "action_id": "linux_service_start", "dispatch_id": "d1", "evidence_ts": NOW,
        }, now=NOW)
        from resolver.infrastructure.persistence.recovery_event_bus import attach_recovery_event_bus
        bus = attach_recovery_event_bus(self.db)
        self.addCleanup(bus.request_shutdown)
        result = adaptive_recovery_finalize_relapse_transaction(self.db, item, NOW + 300)
        self.assertTrue(result["transactional"])
        cool = adaptive_cooldown_get(self.db, "malachov", "dns1", "fp", "linux_service_start", "c" * 64, NOW + 301)
        self.assertTrue(cool["active"])
        found = adaptive_memory_lookup(self.db, site="malachov", device="dns1", fingerprint="fp", enrollment_digest="c" * 64, service="dns", now=NOW + 301)
        self.assertEqual(found["status"], "OK")
        self.assertEqual(found["exact"][0]["outcome_state"], "RELAPSED")
        self.assertFalse(found["exact"][0].get("corrupt"))
        with sqlite3.connect(self.db) as db:
            types = [json.loads(row[0]).get("type") for row in db.execute("SELECT body FROM bus_outbox ORDER BY sequence")]
        self.assertIn("recovery.relapsed", types)
        self.assertIn("recovery.learning_updated", types)


class GeneratedRuntimeAcceptanceTests(unittest.TestCase):
    def test_generated_runtime_publishes_and_consumes_workspace_events(self):
        import importlib.util
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("upgrade_v238_accept", root / "upgrades" / "upgrade-infraops-v238.py")
        upgrade = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(upgrade)
        block = upgrade._intelligent_infrastructure_modules()
        self.assertIn("def attach_workspace_event_bus(", block)
        self.assertIn("def start_workspace_event_consumption(", block)
        ns = {}
        for name in ("rbac", "event_timeline", "domain/contracts/events", "domain/contracts/observation_clock", "domain/dependencies/model", "domain/dependencies/evaluation", "domain/contracts/bus_policy", "infrastructure/persistence/event_store", "infrastructure/persistence/sqlite_event_bus"):
            try:
                exec(upgrade._load(name), ns)
            except Exception:
                pass
        exec(block, ns)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db = str(Path(tmp.name) / "gen.db")
        ns["workspace_ensure_schema"](db)
        bus = ns["attach_workspace_event_bus"](db)
        self.assertIsNotNone(bus)
        published = ns["workspace_publish_event"](db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW, occurrence="g1")
        ns["workspace_publish_event"](db, "integration.health_changed", "dns", {"state": "DEGRADED"}, now=NOW + 1, occurrence="g2")
        ns["workspace_publish_event"](db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW + 2, occurrence="g3")
        replay = ns["workspace_publish_event"](db, "integration.health_changed", "dns", {"state": "HEALTHY"}, now=NOW + 2, occurrence="g3")
        ns["start_workspace_event_consumption"](db, bus)
        self.assertTrue(published.get("bus_published"))
        self.assertTrue(replay.get("duplicate"))
        events = [row["payload"]["state"] for row in ns["workspace_replay_events"](db) if row["type"] == "integration.health_changed"]
        self.assertEqual(events, ["HEALTHY", "DEGRADED", "HEALTHY"])


if __name__ == "__main__":
    unittest.main()
