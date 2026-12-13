"""UX-19 hooks: Alertmanager → inbox without parallel DB/execution."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver.grafana_incident_hooks import (
    intelligence_extension_points,
    normalize_alertmanager_webhook,
    validate_normalized_event,
    write_inbox_batch,
)
from resolver.intelligent_discovery import discover_from_observations, persist_discovery_inventory


class GrafanaIncidentHooksTests(unittest.TestCase):
    def test_normalize_and_write_inbox_batch(self):
        now = time.time()
        events = normalize_alertmanager_webhook(
            {
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "fingerprint": "fp-grafana-1",
                        "labels": {"alertname": "DiskFull", "instance": "nuc1"},
                        "startsAt": "INC-GRAFANA-1",
                    }
                ],
            },
            received=now,
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["status"], "firing")
        self.assertEqual(events[0]["fingerprint"], "fp-grafana-1")
        self.assertFalse(events[0]["invented_data"])
        with tempfile.TemporaryDirectory() as tmp:
            path = write_inbox_batch(events, inbox=tmp, name="batch1.json")
            self.assertTrue(path.is_file())
            loaded = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(loaded[0]["id"], "INC-GRAFANA-1")
            validate_normalized_event(loaded[0])

    def test_rejects_invalid_status(self):
        with self.assertRaises(ValueError):
            validate_normalized_event(
                {
                    "id": "x",
                    "fingerprint": "fp",
                    "status": "pending",
                    "received": time.time(),
                    "labels": {},
                }
            )

    def test_extension_points_forbid_parallel_db(self):
        points = intelligence_extension_points()
        self.assertIs(points["parallel_db"], False)
        self.assertIs(points["parallel_executor"], False)
        self.assertIn("resolver_ingest", points["ingest"])
        self.assertIn("POST /intelligent-discovery", points["do_not_use_for_alerts"])
        self.assertEqual(points.get("ji_contract"), "ux19_ji_shared_v1")
        self.assertEqual(points.get("evidence_api"), "GET /incident-evidence-packs")

    def test_discovery_invent_refuse_does_not_touch_resolver_tables(self):
        """BUG-FR-049 residual: client discovery must not create AutoResolver rows."""
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "agent.db")
            with sqlite3.connect(db_path) as db:
                db.execute(
                    "CREATE TABLE resolver_cases (id TEXT PRIMARY KEY, fingerprint TEXT, "
                    "phase TEXT, generation INTEGER, attempts INTEGER, operation TEXT, "
                    "next_at REAL, started REAL, attempt_at REAL, grafana TEXT, "
                    "last_received REAL, detail TEXT)"
                )
                db.execute(
                    "CREATE TABLE incidents (id TEXT PRIMARY KEY, event TEXT, state TEXT, "
                    "received REAL, updated REAL, session TEXT, report TEXT, proposal TEXT)"
                )
            discovery = discover_from_observations(
                [{"mac": "00:11:22:33:44:55", "hostname": "probe-host"}]
            )
            self.assertTrue(discovery["invented_data"])
            refused = persist_discovery_inventory(db_path, discovery)
            self.assertEqual(refused["status"], "refused_invented")
            with sqlite3.connect(db_path) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM resolver_cases").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
