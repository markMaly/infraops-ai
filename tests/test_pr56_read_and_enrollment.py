import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from email.message import Message
from pathlib import Path
from unittest.mock import Mock, patch

from resolver import execution_admission as admission
from resolver.bootstrap import agent_handler
from resolver.infrastructure.adapters.incidents.cases_feed import ResolverCasesIncidentFeed


class ReadAndEnrollmentTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.path = Path(directory).resolve() / "agent.db"
        self.path.touch(mode=0o600)

    def test_application_admin_required_after_origin_check(self):
        handler = agent_handler._wrap_handler(object)()
        handler.valid = lambda: True
        handler.headers = Message()
        handler.respond = lambda status, body: status
        handler._parity_authorized = lambda: True
        boot = Mock()
        boot.phase9_smarthome_snapshot.return_value = {}
        boot.phase9_incident_snapshot.return_value = {}
        with patch.object(agent_handler, "_CONTAINER", boot), patch.object(
            agent_handler, "network_http_payload", return_value={}
        ) as network, patch("resolver.admin_browser_auth.application_admin_authorized") as auth:
            paths = agent_handler._NETWORK_PATHS | {"/v1/phase9/smarthome", "/v1/phase9/incidents"}
            for granted, expected in ((False, 403), (True, 200)):
                auth.return_value = granted
                for path in paths:
                    with self.subTest(path=path, granted=granted):
                        handler.path = path + "?probe=1"
                        self.assertEqual(handler.do_GET(), expected)
                        self.assertEqual(auth.call_args.kwargs["permission"], "settings.admin")
                        self.assertEqual(auth.call_args.kwargs["path"], path)
                if not granted:
                    network.assert_not_called()
                    boot.phase9_smarthome_snapshot.assert_not_called()
                    boot.phase9_incident_snapshot.assert_not_called()

    def test_event_labels_and_fallback_for_missing_or_invalid_events(self):
        feed = ResolverCasesIncidentFeed(str(self.path))
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript("""
                CREATE TABLE resolver_cases(id, fingerprint, phase, grafana, detail);
                INSERT INTO resolver_cases VALUES
                    (1,'a','open','firing','investigating'),
                    (2,'b','open','firing','{"labels":{"alertname":"legacy"}}'),
                    (3,'c','open','firing','pending');
            """)
            self.assertEqual(feed.list_open_incidents()[1]["summary"], "legacy")
            db.executescript("""
                CREATE TABLE incidents(id, event);
                INSERT INTO incidents VALUES
                    (1,'{"labels":{"alertname":"Lost","service":"dns","instance":"a","job":"probe"}}'),
                    (3,'invalid');
            """)
        rows = feed.list_open_incidents()
        self.assertEqual([r["summary"] for r in rows], ["Lost", "legacy", "c"])
        self.assertEqual(rows[0]["labels"], dict(alertname="Lost", service="dns", instance="a", job="probe"))

    def test_writer_timeout_then_successful_enrollment(self):
        with patch.object(admission, "_SCHEMA_ENROLL_BUSY_MS", 100), patch.object(
            admission, "trusted_agent_database", return_value=True
        ), ThreadPoolExecutor(max_workers=1) as pool:
            with closing(sqlite3.connect(self.path)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                result = pool.submit(admission.ensure_execution_schema, self.path)
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    result.result(timeout=2)
            self.assertEqual(admission.ensure_execution_schema(self.path), self.path)
