"""P2-C — durable event store: idempotency, projections, crash rebuild, full replay."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing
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

    def test_nullable_observation_migration_recovers_stale_temp_table(self):
        legacy_db = Path(self.tmp.name) / "legacy-events.db"
        with closing(sqlite3.connect(legacy_db)) as db:
            db.execute(
                "CREATE TABLE infra_events("
                "sequence INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, "
                "idempotency_key TEXT UNIQUE, type TEXT NOT NULL, source TEXT NOT NULL, "
                "subject TEXT NOT NULL, observed_at REAL NOT NULL, causation_id TEXT, "
                "correlation_id TEXT, schema_version TEXT NOT NULL, body TEXT NOT NULL)"
            )
            db.execute(
                "CREATE TABLE infra_projections("
                "name TEXT PRIMARY KEY, rebuilt_at REAL NOT NULL, "
                "last_sequence INTEGER NOT NULL, snapshot TEXT NOT NULL)"
            )
            db.execute(
                "INSERT INTO infra_events VALUES(1,?,?,?,?,?,?,?,?,?,?)",
                ("legacy-event", "legacy-idem", "incident.firing", "grafana", "inc-1",
                 100.0, None, "corr-1", "infra-event-v1", "{}"),
            )
            db.execute(
                "CREATE TABLE infra_events_observed_nullable("
                "sequence INTEGER PRIMARY KEY, interrupted_copy TEXT)"
            )
            db.commit()

        store = SqliteEventStore(legacy_db)
        store.ensure_schema()
        with closing(sqlite3.connect(legacy_db)) as db:
            observed = next(
                row
                for row in db.execute("PRAGMA table_info(infra_events)").fetchall()
                if row[1] == "observed_at"
            )
            self.assertEqual(observed[3], 0)
            self.assertIsNone(
                db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='infra_events_observed_nullable'"
                ).fetchone()
            )
            event = db.execute(
                "SELECT event_id, idempotency_key, observed_at FROM infra_events"
            ).fetchone()
        self.assertEqual(event, ("legacy-event", "legacy-idem", 100.0))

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

    def test_retry_preserves_first_observation_time_and_distinct_observations(self):
        original = infrastructure_event(
            type="discovery.observation", source="test", subject="device-1",
            observed_at=100.0, idempotency_key="observation-retry",
            payload={"state": "healthy"},
        )
        self.store.append(original)
        retry = infrastructure_event(
            type="discovery.observation", source="test", subject="device-1",
            observed_at=250.0, idempotency_key="observation-retry",
            payload={"state": "healthy"},
        )
        result = self.store.append(retry)
        self.assertEqual(result["status"], "duplicate")
        saved = self.store.get(result["event_id"])
        self.assertEqual(saved["observed_at"], 100.0)

        separate = infrastructure_event(
            type="discovery.observation", source="test", subject="device-1",
            observed_at=250.0, idempotency_key="observation-distinct",
            payload={"state": "healthy"},
        )
        distinct_result = self.store.append(separate)
        self.assertTrue(distinct_result["appended"])
        self.assertNotEqual(distinct_result["event_id"], result["event_id"])
        self.assertEqual(len(self.store.list_since(sequence=0, limit=10)), 2)

    def test_event_id_is_immutable_and_conflicts_are_rejected(self):
        original = infrastructure_event(
            type="incident.evidence_pack", source="test", subject="inc-identity",
            observed_at=100.0, event_id="immutable-event-id",
            idempotency_key="immutable-event-key", payload={"phase": "firing"},
        )
        self.store.append(original)
        self.assertEqual(self.store.append(dict(original))["status"], "duplicate")
        with self.assertRaisesRegex(ValueError, "event_idempotency_key_conflict"):
            self.store.append(dict(original, payload={"phase": "resolved"}))
        with self.assertRaisesRegex(ValueError, "event_id_identity_conflict"):
            self.store.append(dict(original, observed_at=101.0))

    def test_concurrent_retries_append_one_canonical_event(self):
        from concurrent.futures import ThreadPoolExecutor

        events = [
            infrastructure_event(
                type="discovery.observation", source="concurrent", subject="device-1",
                observed_at=stamp, idempotency_key="concurrent-retry",
                payload={"status": "up"},
            )
            for stamp in (100.0, 101.0)
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(self.store.append, events))
        self.assertEqual(sum(result["appended"] for result in results), 1)
        self.assertEqual(sum(result["status"] == "duplicate" for result in results), 1)
        self.assertEqual(len(self.store.list_since(sequence=0, limit=10)), 1)

    def test_idempotency_key_reuse_with_different_payload_is_rejected(self):
        original = infrastructure_event(
            type="incident.evidence_pack",
            source="test",
            subject="inc-1",
            idempotency_key="idem-conflict",
            payload={"phase": "firing"},
        )
        self.store.append(original)
        conflicting = dict(original, payload={"phase": "resolved"})

        with self.assertRaisesRegex(ValueError, "event_idempotency_key_conflict"):
            self.store.append(conflicting)

        events = self.store.list_since(sequence=0, limit=10)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["payload"], {"phase": "firing"})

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
        # EDA-018: policy/execution rebuild ≡ incremental consumers (all events + overlay).
        self.assertEqual(pol["count"], 3)
        self.assertEqual(exe["count"], 3)
        self.assertEqual(inc["count"], 1)
        self.assertEqual(inc["snapshot"]["items"][0]["authority"], "none")
        self.assertTrue(
            all("effect" in item for item in pol["snapshot"]["items"]),
            msg="policy rebuild must include effect_overlay",
        )
        self.assertTrue(
            all("effect" in item for item in exe["snapshot"]["items"]),
            msg="execution rebuild must include effect_overlay",
        )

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

    def test_iter_since_pages_past_list_since_clamp(self):
        """>1000 events must not silently drop on rebuild / iter_since."""
        total = 1500
        for i in range(total):
            self.store.append(
                infrastructure_event(
                    type="discovery.observation",
                    source="discovery",
                    subject=f"dev-{i}",
                    idempotency_key=f"page-{i}",
                    observed_at=float(i),
                )
            )
        clamped = self.store.list_since(sequence=0, limit=10000)
        self.assertEqual(len(clamped), 1000)  # API clamp still present
        streamed = list(self.store.iter_since(sequence=0, batch_size=500))
        self.assertEqual(len(streamed), total)
        rebuilt = self.store.rebuild_projection("infrastructure")
        self.assertEqual(rebuilt["count"], total)
        self.assertEqual(rebuilt["last_sequence"], total)
        self.assertFalse(rebuilt.get("cas_skipped"))

    def test_rebuild_projection_over_10k_no_silent_loss(self):
        total = 10050
        for i in range(total):
            self.store.append(
                infrastructure_event(
                    type="discovery.observation",
                    source="discovery",
                    subject=f"big-{i}",
                    idempotency_key=f"big-{i}",
                    observed_at=float(i),
                )
            )
        rebuilt = self.store.rebuild_projection("infrastructure")
        self.assertEqual(rebuilt["count"], total)
        self.assertEqual(rebuilt["last_sequence"], total)
        self.assertEqual(rebuilt.get("high_water_mark"), total)
        streamed = sum(1 for _ in self.store.iter_since(sequence=0, batch_size=750))
        self.assertEqual(streamed, total)

    def test_concurrent_append_and_rebuild_consistent(self):
        errors: list[BaseException] = []
        rebuild_results: list[dict] = []

        def appender(start: int, n: int):
            try:
                for i in range(start, start + n):
                    self.store.append(
                        infrastructure_event(
                            type="discovery.observation",
                            source="conc",
                            subject=f"c-{i}",
                            idempotency_key=f"conc-{i}",
                            observed_at=float(i),
                        )
                    )
            except BaseException as exc:  # noqa: BLE001 — collect for assert
                errors.append(exc)

        def rebuilder():
            try:
                for _ in range(5):
                    rebuild_results.append(self.store.rebuild_projection("infrastructure"))
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [
            threading.Thread(target=appender, args=(0, 200)),
            threading.Thread(target=appender, args=(200, 200)),
            threading.Thread(target=rebuilder),
            threading.Thread(target=rebuilder),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        final = self.store.rebuild_projection("infrastructure")
        self.assertEqual(final["count"], 400)
        self.assertEqual(final["last_sequence"], 400)
        # Snapshots must never report more items than last_sequence / HWM.
        for row in rebuild_results:
            self.assertLessEqual(row["count"], row["last_sequence"])
            self.assertLessEqual(row["last_sequence"], 400)


if __name__ == "__main__":
    unittest.main()
