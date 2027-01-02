"""PR6-AUD-016: Jira outbox binds to the enqueued generation, never MAX()."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch


class _JiraHandler(BaseHTTPRequestHandler):
    create_count = 0
    last_body = None

    def log_message(self, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length else b"{}"
        _JiraHandler.last_body = raw
        if self.path.endswith("/issue"):
            _JiraHandler.create_count += 1
            body = json.dumps({"id": "10001", "key": f"OPS-{_JiraHandler.create_count}"}).encode()
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class JiraGenerationBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        data = Path(self.tmp.name)
        self.db = data / "agent.sqlite"
        self.stop = data / "emergency-stop"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _JiraHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        _JiraHandler.create_count = 0

        self.env = patch.dict(
            os.environ,
            {
                "INFRAOPS_STAGING": "1",
                "INFRAOPS_STAGING_DATA": str(data),
                "INFRAOPS_AGENT_STOP_DATABASE": str(self.db),
                "INFRAOPS_EXECUTOR_STOP_FILE": str(self.stop),
                "INFRAOPS_JIRA_BASE": f"http://127.0.0.1:{self.port}",
                "INFRAOPS_AGENT_DATABASE_UID": "0",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)

        import importlib
        import staging.agent_entrypoint as agent

        importlib.reload(agent)
        self.agent = agent
        agent.ensure_layout()
        agent.init_database()
        with agent.closing(agent.sqlite3.connect(agent.DB)) as db, db:
            db.execute(
                """INSERT INTO resolver_cases
                   (id,generation,phase,grafana,attempts,fingerprint,recurrence,jira)
                   VALUES (?,?,?,?,?,?,?,?)""",
                ("INC-GEN", 1, "ingested", "firing", 1, "fp", 0, None),
            )
            db.execute(
                """INSERT INTO resolver_cases
                   (id,generation,phase,grafana,attempts,fingerprint,recurrence,jira)
                   VALUES (?,?,?,?,?,?,?,?)""",
                ("INC-GEN", 2, "ingested", "firing", 1, "fp", 1, None),
            )

    def test_create_binds_to_enqueued_generation_not_max(self):
        self.agent.enqueue_jira(
            "INC-GEN",
            "create",
            {"fields": {"summary": "old generation ticket"}},
            generation=1,
        )
        self.agent.jira_tick()
        with self.agent.closing(self.agent.sqlite3.connect(self.agent.DB)) as db:
            g1 = db.execute(
                "SELECT jira FROM resolver_cases WHERE id=? AND generation=?",
                ("INC-GEN", 1),
            ).fetchone()[0]
            g2 = db.execute(
                "SELECT jira FROM resolver_cases WHERE id=? AND generation=?",
                ("INC-GEN", 2),
            ).fetchone()[0]
            status = db.execute("SELECT status,generation FROM jira_outbox").fetchone()
        self.assertEqual(g1, "OPS-1")
        self.assertIsNone(g2)
        self.assertEqual(status[0], "confirmed")
        self.assertEqual(status[1], 1)
        self.assertEqual(_JiraHandler.create_count, 1)


if __name__ == "__main__":
    unittest.main()
