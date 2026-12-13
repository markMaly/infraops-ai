from __future__ import annotations

import unittest

from resolver.domain.incident_labels import (
    is_open_incident,
    labels_for_incident,
    open_incidents,
)


class IncidentLabelsTests(unittest.TestCase):
    def test_labels_prefer_event_then_row(self):
        self.assertEqual(
            labels_for_incident({"event": {"labels": {"alertname": "WANLatencyHigh"}}}),
            {"alertname": "WANLatencyHigh"},
        )
        self.assertEqual(
            labels_for_incident({"labels": {"service": "dns"}}),
            {"service": "dns"},
        )

    def test_open_filter(self):
        rows = [
            {"id": "1", "state": "open"},
            {"id": "2", "status": "resolved"},
            {"id": "3", "state": "closed"},
            {"id": "4"},
            "bad",
        ]
        self.assertTrue(is_open_incident(rows[0]))
        self.assertFalse(is_open_incident(rows[1]))
        opened = open_incidents(rows)
        self.assertEqual([r["id"] for r in opened], ["1", "4"])


if __name__ == "__main__":
    unittest.main()
