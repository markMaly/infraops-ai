"""Jira lifecycle against an isolated Jira-compatible HTTP service."""
from __future__ import annotations

from contextlib import closing
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

_TESTS = Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
import test_upgrade_v232 as legacy  # noqa: E402
from resolver.jira_sync import JiraHistory  # noqa: E402


class _IsolatedJiraState:
    def __init__(self, project="OPS"):
        self.project = project
        self.issues = {}
        self.comments = {}
        self.next_id = 1
        self.account_id = "acct-isolated-1"
        self.lock = threading.Lock()

    def create(self, fields):
        with self.lock:
            key = f"{self.project}-{self.next_id}"
            self.next_id += 1
            self.issues[key] = {
                "key": key,
                "fields": {
                    "project": fields.get("project") or {"key": self.project},
                    "issuetype": fields.get("issuetype") or {"id": "10001"},
                    "summary": fields.get("summary") or "",
                    "labels": list(fields.get("labels") or []),
                    "description": fields.get("description"),
                    "status": {"statusCategory": {"key": "new"}},
                    "resolution": None,
                    "updated": "2026-01-01T00:00:00.000+0000",
                },
            }
            self.comments[key] = []
            return key

    def search(self, jql):
        with self.lock:
            rows = []
            for key, issue in self.issues.items():
                labels = issue["fields"].get("labels") or []
                if any(label in jql for label in labels):
                    rows.append(
                        {
                            "key": key,
                            "fields": {
                                "status": issue["fields"]["status"],
                                "resolution": issue["fields"].get("resolution"),
                                "updated": issue["fields"].get("updated"),
                            },
                        }
                    )
            return rows


class IsolatedJiraService:
    """Minimal Jira Cloud REST surface for hermetic lifecycle tests."""

    def __init__(self):
        self.state = _IsolatedJiraState()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def _read_json(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                return json.loads(raw.decode() or "{}")

            def _write(self, code, body=None):
                if body is None:
                    payload = b""
                else:
                    payload = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def do_GET(self):
                path = urlparse(self.path).path
                if path == "/rest/api/3/myself":
                    return self._write(200, {"accountId": parent.state.account_id})
                if path.startswith("/rest/api/3/issue/") and path.endswith("/comment"):
                    key = path.split("/")[5]
                    comments = parent.state.comments.get(key, [])
                    return self._write(
                        200,
                        {
                            "comments": comments,
                            "startAt": 0,
                            "total": len(comments),
                            "maxResults": 50,
                        },
                    )
                if path.startswith("/rest/api/3/issue/") and path.endswith("/transitions"):
                    return self._write(
                        200,
                        {
                            "transitions": [
                                {"id": "31", "to": {"statusCategory": {"key": "done"}}}
                            ]
                        },
                    )
                if path.startswith("/rest/api/3/issue/"):
                    key = path.rstrip("/").split("/")[-1]
                    issue = parent.state.issues.get(key)
                    if issue is None:
                        return self._write(404, {"error": "missing"})
                    return self._write(200, issue)
                return self._write(404, {"error": "unknown"})

            def do_POST(self):
                path = urlparse(self.path).path
                body = self._read_json()
                if path == "/rest/api/3/search/jql":
                    issues = parent.state.search(body.get("jql") or "")
                    return self._write(200, {"issues": issues, "isLast": True})
                if path == "/rest/api/3/issue":
                    key = parent.state.create(body.get("fields") or {})
                    return self._write(201, {"key": key})
                if path.startswith("/rest/api/3/issue/") and path.endswith("/comment"):
                    key = path.split("/")[5]
                    with parent.state.lock:
                        comment = {
                            "id": str(len(parent.state.comments.get(key, [])) + 1),
                            "author": {"accountId": parent.state.account_id},
                            "updateAuthor": {"accountId": parent.state.account_id},
                            "body": body.get("body"),
                        }
                        parent.state.comments.setdefault(key, []).append(comment)
                    return self._write(201, comment)
                if path.startswith("/rest/api/3/issue/") and path.endswith("/transitions"):
                    key = path.split("/")[5]
                    with parent.state.lock:
                        issue = parent.state.issues.get(key)
                        if issue is not None:
                            issue["fields"]["status"] = {"statusCategory": {"key": "done"}}
                    return self._write(204)
                return self._write(404, {"error": "unknown"})

        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{self._httpd.server_address[1]}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def start(self):
        self._thread.start()
        return self

    def stop(self):
        self._httpd.shutdown()
        self._httpd.server_close()

    def client(self) -> JiraHistory:
        client = object.__new__(JiraHistory)
        client.origin = self.origin
        client.project = "OPS"
        client.authorization = "Basic dGVzdDp0b2tlbg=="
        import urllib.request

        client.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return client


class JiraIsolatedHttpLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.service = IsolatedJiraService().start()
        self.addCleanup(self.service.stop)
        self.client = self.service.client()

    def test_client_create_search_comment_close_on_isolated_service(self):
        key = self.client.create_incident("fp-isolated", "10001", "episode-" + "a" * 32)
        self.assertEqual(key, "OPS-1")
        matches = self.client.search("fp-isolated")
        self.assertEqual(matches, [{"key": "OPS-1", "done": False}])
        self.client.append_episode(key, "episode-" + "a" * 32, "resolved", 1)
        self.assertEqual(len(self.service.state.comments[key]), 1)
        self.assertEqual(self.client.close_verified_incident(key, "31"), "closed")
        self.assertEqual(
            self.service.state.issues[key]["fields"]["status"]["statusCategory"]["key"],
            "done",
        )

    def test_resolver_open_publish_close_against_isolated_service(self):
        fixture = legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        env = fixture.env
        env["resolver_jira_client"] = lambda: self.client
        p = patch.dict(
            os.environ,
            {
                "INFRAOPS_JIRA_ENABLED": "1",
                "INFRAOPS_JIRA_WRITE_ENABLED": "1",
                "INFRAOPS_JIRA_OPEN_ON_FIRING": "1",
                "INFRAOPS_JIRA_ISSUE_TYPE_ID": "10001",
                "INFRAOPS_JIRA_AUTO_CLOSE": "1",
                "INFRAOPS_JIRA_DONE_TRANSITION_ID": "31",
            },
        )
        p.start()
        self.addCleanup(p.stop)

        import sqlite3
        import time

        fixture.event()
        env["resolver_jira_open"]()
        self.assertEqual(len(self.service.state.issues), 1)
        key = next(iter(self.service.state.issues))

        # Resolved (not escalated) so closure eligibility is not blocked by escalated outcomes.
        fixture.phase("resolved")
        with closing(sqlite3.connect(fixture.db)) as db, db:
            db.execute(
                "INSERT OR IGNORE INTO resolver_outcomes VALUES ('alert-1',1,'fp-1','verified_repair',1,'operation','verified',?)",
                (time.time(),),
            )
        env["resolver_jira_publish"]()
        self.assertEqual(len(self.service.state.comments[key]), 1)
        env["resolver_jira_publish"]()
        self.assertEqual(len(self.service.state.comments[key]), 1)

        # Grafana resolved clears active firing gate for closure.
        fixture.event("resolved")
        env["resolver_jira_publish"]()
        env["resolver_jira_close_pending"]()
        env["resolver_jira_close_pending"]()
        self.assertEqual(
            self.service.state.issues[key]["fields"]["status"]["statusCategory"]["key"],
            "done",
        )
        closure = fixture.rows("jira_closure")
        self.assertTrue(closure)
        self.assertEqual(closure[0][2], "closed")


if __name__ == "__main__":
    unittest.main()
