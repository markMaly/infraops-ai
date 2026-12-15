"""P2-C — durable event store: idempotency, projections, crash rebuild."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.event_store import SqliteEventStore


class DurableEventStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "events.db"
        self.store = SqliteEventStore(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_append_identity_and_idempotency(self):
        event = infrastructure_event(
            type="incident.evidence_pack",
            source="test",
            subject="inc-1",
            correlation_id="corr-1",
            causation_id="cause-1",
            idempotency_key="idem-1",
            provenance={"producer": "unit"},
            payload={"token": "sk-abcdefghijklmnopqrstuvwxyz"},
        )
        self.assertIn("event_id", event)
        self.assertEqual(event["schema_version"], "infra-event-v2")
        self.assertTrue(event.get("redacted"))
        first = self.store.append(event)
        self.assertTrue(first["appended"])
        second = self.store.append(event)
        self.assertEqual(second["status"], "duplicate")
        self.assertFalse(second["appended"])
        self.assertTrue(self.store.detect_duplicate("idem-1"))
        loaded = self.store.get(first["event_id"])
        self.assertEqual(loaded["subject"], "inc-1")
        self.assertEqual(loaded["authority"], "none")

    def test_out_of_order_projection_rebuild(self):
        older = infrastructure_event(
            type="discovery.observation",
            source="discovery",
            subject="dev-a",
            observed_at=100.0,
            idempotency_key="d1",
        )
        newer = infrastructure_event(
            type="discovery.observation",
            source="discovery",
            subject="dev-b",
            observed_at=200.0,
            idempotency_key="d2",
        )
        # Append out of observed order
        self.store.append(newer)
        self.store.append(older)
        rebuilt = self.store.rebuild_projection("infrastructure")
        items = rebuilt["snapshot"]["items"]
        self.assertEqual([i["subject"] for i in items], ["dev-a", "dev-b"])
        snap = self.store.projection_snapshot("infrastructure")
        self.assertEqual(snap["last_sequence"], rebuilt["last_sequence"])

    def test_projection_kinds_and_authority_clamp(self):
        self.store.append(
            infrastructure_event(
                type="policy.decision",
                source="policy_enforcement",
                subject="mutate",
                idempotency_key="p1",
            )
        )
        self.store.append(
            infrastructure_event(
                type="recovery.outcome",
                source="recovery",
                subject="plan-1",
                idempotency_key="r1",
            )
        )
        self.store.append(
            {
                "type": "incident.evidence_pack",
                "source": "pack",
                "subject": "i1",
                "observed_at": 1.0,
                "evidence_class": "observed",
                "authority": "execute",  # must clamp
                "idempotency_key": "i1",
                "event_id": "forced1",
                "schema_version": "infra-event-v2",
            }
        )
        pol = self.store.rebuild_projection("policy")
        exe = self.store.rebuild_projection("execution")
        inc = self.store.rebuild_projection("incident")
        self.assertEqual(pol["count"], 1)
        self.assertEqual(exe["count"], 1)
        self.assertEqual(inc["count"], 1)
        self.assertEqual(inc["snapshot"]["items"][0]["authority"], "none")

    def test_crash_recovery_rebuild_from_log(self):
        self.store.append(
            infrastructure_event(
                type="discovery.observation",
                source="discovery",
                subject="dev",
                idempotency_key="x1",
            )
        )
        # Simulate crash: drop projection table rows, rebuild from log.
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(self.db)) as db:
            db.execute("DELETE FROM infra_projections")
            db.commit()
        rebuilt = self.store.projection_snapshot("infrastructure")
        self.assertEqual(rebuilt["snapshot"]["items"][0]["subject"], "dev")


if __name__ == "__main__":
    unittest.main()
