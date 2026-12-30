"""Durable event bus regressions for publication, claims, leases, replay and shutdown.

Delivery is at-least-once with durable receipts — never claimed as exactly-once.
"""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
from contextlib import closing
import unittest
from pathlib import Path

from resolver.bootstrap.phase2_wiring import (
    bootstrap_production_event_bus,
    register_standard_consumers,
    wire_event_bus_stack,
)
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.event_bus_lifecycle import (
    build_dispatcher,
    verify_eda_lifecycle,
)
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


class EventBusSchemaMigrationTests(unittest.TestCase):
    def test_legacy_schema_upgrade_is_repeatable(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "legacy.db"
            with closing(sqlite3.connect(database)) as db, db:
                db.execute(
                    "CREATE TABLE bus_outbox ("
                    "outbox_id INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL, "
                    "sequence INTEGER, aggregate_id TEXT NOT NULL, body TEXT NOT NULL, "
                    "created_at REAL NOT NULL, available_at REAL NOT NULL, "
                    "attempts INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'pending', "
                    "last_error TEXT, schema_version TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE bus_dlq_resolutions ("
                    "resolution_id INTEGER PRIMARY KEY AUTOINCREMENT, outbox_id INTEGER, "
                    "event_id TEXT NOT NULL, resolution_type TEXT NOT NULL, reason TEXT NOT NULL, "
                    "authorized_by TEXT NOT NULL, auth_source TEXT NOT NULL, created_at REAL NOT NULL)"
                )
            bus = SqliteEventBus(database, auto_recover_on_start=False)
            bus.ensure_schema()
            with closing(sqlite3.connect(database)) as db:
                outbox_columns = {
                    row[1] for row in db.execute("PRAGMA table_info(bus_outbox)")
                }
                resolution_columns = {
                    row[1] for row in db.execute("PRAGMA table_info(bus_dlq_resolutions)")
                }
            self.assertTrue(
                {"claimed_by", "lease_expires_at", "fencing_token"}.issubset(outbox_columns)
            )
            self.assertIn("compensation_evidence", resolution_columns)

    def test_interrupted_schema_upgrade_rolls_back_created_tables(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = Path(tmp) / "invalid-legacy.db"
            with closing(sqlite3.connect(database)) as db, db:
                db.execute("CREATE TABLE bus_outbox (outbox_id INTEGER PRIMARY KEY)")
            with self.assertRaises(sqlite3.OperationalError):
                SqliteEventBus(database, auto_recover_on_start=False)
            with closing(sqlite3.connect(database)) as db:
                tables = {
                    row[0]
                    for row in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"
                    )
                }
            self.assertNotIn("bus_receipts", tables)
            self.assertNotIn("bus_consumer_claims", tables)


class EventBusAtomicPublishTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.store = SqliteEventStore(self.db)
        self.bus = SqliteEventBus(
            self.db,
            event_store=self.store,
            worker_id="w-atomic",
            auto_recover_on_start=False,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_crash_between_append_and_outbox_rolls_back_both(self):
        event = infrastructure_event(
            type="discovery.observation",
            source="test",
            subject="dev-1",
            idempotency_key="atomic-1",
        )
        result = self.bus.publish(event, _fail_after_append=True)
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "rolled_back")
        self.assertFalse(result.get("appended"))
        self.assertIsNone(self.store.get(str(event["event_id"])))
        with closing(sqlite3.connect(self.db)) as db, db:
            n_events = db.execute("SELECT COUNT(*) FROM infra_events").fetchone()[0]
            n_outbox = db.execute("SELECT COUNT(*) FROM bus_outbox").fetchone()[0]
        self.assertEqual(n_events, 0)
        self.assertEqual(n_outbox, 0)

    def test_publish_atomic_success_has_both_rows(self):
        event = infrastructure_event(
            type="discovery.observation",
            source="test",
            subject="dev-1",
            idempotency_key="atomic-2",
        )
        pub = self.bus.publish(event)
        self.assertTrue(pub["ok"])
        self.assertTrue(pub["atomic"])
        self.assertIsNotNone(self.store.get(str(event["event_id"])))
        counts = self.bus.outbox_status_counts()
        self.assertEqual(counts.get("pending", 0), 1)

    def test_concurrent_publication_creates_one_event_and_outbox_row(self):
        from concurrent.futures import ThreadPoolExecutor

        events = [
            infrastructure_event(
                type="discovery.observation", source="concurrent", subject="dev-1",
                observed_at=stamp, idempotency_key="concurrent-publish",
                payload={"status": "up"},
            )
            for stamp in (100.0, 101.0)
        ]
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(self.bus.publish, events))
        self.assertTrue(all(result["ok"] for result in results))
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM infra_events").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM bus_outbox").fetchone()[0], 1)

    def test_republishing_delivered_event_does_not_create_new_outbox_work(self):
        calls = []
        self.bus.register_consumer(
            consumer_id="once", handler=lambda event: calls.append(event["event_id"]) or {"persisted": True},
            idempotency_key="register-once",
        )
        event = infrastructure_event(
            type="discovery.observation", source="test", subject="dev-replay",
            idempotency_key="replay-after-delivery",
        )
        self.assertTrue(self.bus.publish(event)["published"])
        self.bus.drain_outbox()
        self.assertEqual(calls, [event["event_id"]])

        duplicate = self.bus.publish(event)
        self.assertEqual(duplicate["status"], "duplicate_outbox")
        self.assertFalse(duplicate["published"])
        self.bus.drain_outbox()
        self.assertEqual(calls, [event["event_id"]])
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM bus_outbox").fetchone()[0], 1)

    def test_split_db_fail_closed(self):
        other = Path(self.tmp.name) / "other.db"
        store = SqliteEventStore(other)
        bus = SqliteEventBus(self.db, event_store=store, auto_recover_on_start=False)
        pub = bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="x",
                idempotency_key="split-1",
            )
        )
        self.assertFalse(pub["ok"])
        self.assertEqual(pub["status"], "split_db_unsupported")


class ConsumerClaimIdempotencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-claim",
            auto_recover_on_start=False,
            max_attempts=3,
            base_backoff_seconds=0.001,
        )
        self.calls = {"n": 0}

    def tearDown(self):
        self.tmp.cleanup()

    def test_concurrent_drain_single_delivery_via_receipts(self):
        def handler(event):
            self.calls["n"] += 1
            time.sleep(0.01)
            return {"ok": True}

        self.bus.register_consumer(consumer_id="c1", handler=handler, idempotency_key="reg-c1")
        self.bus.publish(
            infrastructure_event(
                type="incident.evidence_pack",
                source="test",
                subject="i1",
                idempotency_key="conc-1",
            )
        )
        errors = []

        def drain():
            try:
                self.bus.drain_outbox()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=drain) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        # Claim fencing: only one drain wins the lease for the single outbox row.
        self.assertEqual(self.calls["n"], 1)
        # After successful delivery, replay must not re-invoke handler (receipt).
        before = self.calls["n"]
        replay = self.bus.replay()
        self.assertGreaterEqual(replay.get("duplicates", 0), 1)
        self.assertEqual(self.calls["n"], before)

    def test_crash_after_handler_before_receipt_redelivers(self):
        """At-least-once: handler ran but receipt missing → redelivery (not exactly-once)."""
        calls = {"n": 0}

        def handler(event):
            calls["n"] += 1
            return {"ok": True}

        consumer = None

        def wrapping(event):
            nonlocal consumer
            # Use internal skip_receipt path via monkeypatch on first call only.
            return handler(event)

        self.bus.register_consumer(consumer_id="ack", handler=wrapping, idempotency_key="reg-ack")
        # Force first delivery without receipt by calling _deliver_one directly.
        event = infrastructure_event(
            type="incident.evidence_pack",
            source="test",
            subject="i2",
            idempotency_key="ack-1",
        )
        pub = self.bus.publish(event)
        self.assertTrue(pub["published"])
        # Manually claim + deliver without receipt (must supply fence via active map).
        fence = 1
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() + 30, fence, pub["outbox_id"]),
            )
            db.commit()
        self.bus._active_handler_claims[int(pub["outbox_id"])] = fence
        consumer = self.bus._consumers["ack"]
        outcome = self.bus._deliver_one(
            consumer=consumer,
            event=dict(event),
            outbox_id=pub["outbox_id"],
            replay=False,
            skip_receipt=True,
        )
        self.assertEqual(outcome["status"], "delivered_unacked")
        self.assertEqual(calls["n"], 1)
        # Requeue and drain — must deliver again (at-least-once), then receipt sticks.
        self.bus.recover_inflight(only_expired=False, worker_id=self.bus.worker_id)
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(drained["delivered"], 1)
        self.assertEqual(calls["n"], 2)
        self.bus.replay()
        self.assertEqual(calls["n"], 2)

    def test_no_consumers_leaves_pending(self):
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="z",
                idempotency_key="noc-1",
            )
        )
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["deferred_no_consumer"], 1)
        self.assertEqual(self.bus.outbox_status_counts().get("pending"), 1)
        self.assertNotIn("done", self.bus.outbox_status_counts())


class EventBusLeaseFencingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_recover_does_not_steal_active_foreign_lease(self):
        a = SqliteEventBus(self.db, worker_id="worker-a", lease_seconds=60, auto_recover_on_start=False)
        b = SqliteEventBus(self.db, worker_id="worker-b", lease_seconds=60, auto_recover_on_start=False)
        a.register_consumer(consumer_id="c", handler=lambda e: {"ok": True}, idempotency_key="reg-c")
        pub = a.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="dev",
                idempotency_key="lease-1",
            )
        )
        # Simulate A claimed with long lease.
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=? WHERE outbox_id=?",
                ("worker-a", time.time() + 120, pub["outbox_id"]),
            )
            db.commit()
        recovered = b.recover_inflight(only_expired=True)
        self.assertEqual(recovered["requeued"], 0)
        self.assertEqual(a.outbox_status_counts().get("processing"), 1)

    def test_expired_lease_recoverable_by_other_worker(self):
        a = SqliteEventBus(self.db, worker_id="worker-a", lease_seconds=0.05, auto_recover_on_start=False)
        b = SqliteEventBus(self.db, worker_id="worker-b", lease_seconds=30, auto_recover_on_start=False)
        pub = a.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="dev",
                idempotency_key="lease-2",
            )
        )
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=? WHERE outbox_id=?",
                ("worker-a", time.time() - 1, pub["outbox_id"]),
            )
            db.commit()
        recovered = b.recover_inflight(only_expired=True)
        self.assertEqual(recovered["requeued"], 1)
        self.assertEqual(b.outbox_status_counts().get("pending"), 1)


class EventReplayOutcomeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(self.db, auto_recover_on_start=False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_replay_ok_false_on_handler_error(self):
        def boom(_event):
            raise RuntimeError("replay-boom")

        self.bus.register_consumer(consumer_id="boom", handler=boom, idempotency_key="reg-boom")
        self.bus.publish(
            infrastructure_event(
                type="incident.evidence_pack",
                source="test",
                subject="x",
                idempotency_key="re-1",
            )
        )
        # Persist via publish; drain would DLQ — replay from store directly.
        result = self.bus.replay()
        self.assertFalse(result["ok"])
        self.assertEqual(result["status"], "replay_incomplete")
        self.assertGreaterEqual(result["errors"], 1)
        self.assertFalse(result["physical_writes"])

    def test_replay_ok_false_on_unavailable(self):
        self.bus.register_consumer(
            consumer_id="u1",
            handler=lambda e: {"ok": True},
            idempotency_key="reg-u1",
        )
        self.bus.set_consumer_available("u1", False)
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="y",
                idempotency_key="re-2",
            )
        )
        result = self.bus.replay()
        self.assertFalse(result["ok"])
        self.assertGreaterEqual(result["unavailable"], 1)


class EventBusShutdownTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-shut",
            auto_recover_on_start=False,
            lease_seconds=60,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_shutdown_requeues_idle_owned_processing(self):
        """Idle (non-handler) owned claims are requeued on shutdown."""
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="s",
                idempotency_key="shut-1",
            )
        )
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() + 60, 1, pub["outbox_id"]),
            )
            db.commit()
        self.bus.request_shutdown()
        self.assertEqual(self.bus.outbox_status_counts().get("pending"), 1)
        self.assertNotIn("processing", self.bus.outbox_status_counts())

    def test_dispatcher_stop_restart_bounded(self):
        register_standard_consumers(self.bus)
        dispatcher = build_dispatcher(self.bus, idle_sleep=0.005)
        started = dispatcher.start()
        self.assertTrue(started["ok"])
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="d",
                idempotency_key="disp-1",
            )
        )
        time.sleep(0.05)
        stopped = dispatcher.stop(timeout=2.0)
        self.assertTrue(stopped["ok"])
        # Restart-safe: new bus recovers expired/own, re-register consumers.
        stack = wire_event_bus_stack(self.db, worker_id="w-restart")
        meta = stack["event_bus"].reload_consumer_registrations()
        self.assertGreaterEqual(meta["count"], 1)
        register_standard_consumers(stack["event_bus"])
        drained = stack["event_bus"].drain_outbox()
        self.assertIn(drained["status"], {"drained", "shutting_down"})


class EventOrderingAndProjectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            auto_recover_on_start=False,
            max_attempts=3,
            base_backoff_seconds=0.001,
        )
        self.order: list[int] = []

    def tearDown(self):
        self.tmp.cleanup()

    def test_aggregate_order_preserved_under_retry(self):
        fail_once = {"n": 0}

        def handler(event):
            seq = int(event.get("sequence") or 0)
            if seq == 1 and fail_once["n"] == 0:
                fail_once["n"] += 1
                raise RuntimeError("transient")
            self.order.append(seq)
            return {"ok": True, "sequence": seq}

        self.bus.register_consumer(consumer_id="ord", handler=handler, idempotency_key="reg-ord")
        for i in range(3):
            self.bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="test",
                    subject="same-agg",
                    idempotency_key=f"ord-{i}",
                )
            )
        # First drain: seq1 fails → retry; seq2/3 must not leapfrog (aggregate blocked).
        first = self.bus.drain_outbox(max_batch=10)
        self.assertGreaterEqual(first.get("retried", 0), 1)
        self.assertEqual(self.order, [])
        time.sleep(0.01)
        # Subsequent drains complete remaining in order.
        for _ in range(8):
            self.bus.drain_outbox(max_batch=10)
            if len(self.order) >= 3:
                break
        self.assertEqual(self.order, [1, 2, 3])

    def test_producer_publish_sets_bus_true_and_no_physical(self):
        from resolver.application.use_cases.infrastructure_events import project_infrastructure_events

        register_standard_consumers(self.bus)
        result = project_infrastructure_events(
            discovery_observations=[{"device_id": "d1", "observed_at": time.time()}],
            event_bus=self.bus,
        )
        self.assertTrue(result["bus"])
        self.assertFalse(result["physical_writes"])
        self.assertFalse(result["execution_authorization"])
        drained = self.bus.drain_outbox()
        self.assertFalse(drained["physical_writes"])
        cp = self.bus.checkpoint(consumer_id="projection.default", group="standard")
        self.assertGreaterEqual(cp["last_sequence"], 0)
        # EDA-007: durable projection persisted (not placeholder ack).
        snap = self.bus.store.projection_snapshot("infrastructure")
        self.assertGreaterEqual(len(snap.get("snapshot", {}).get("items") or []), 1)


class EventFencingTokenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_stale_worker_cannot_complete_after_token_reclaim(self):
        a = SqliteEventBus(self.db, worker_id="wa", lease_seconds=0.05, auto_recover_on_start=False)
        b = SqliteEventBus(self.db, worker_id="wb", lease_seconds=30, auto_recover_on_start=False)
        hold = threading.Event()

        def slow(_event):
            hold.wait(timeout=2.0)
            return {"ok": True, "persisted": True}

        b.register_consumer(consumer_id="c2", handler=slow, idempotency_key="reg-c2")
        pub = a.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="dev",
                idempotency_key="ft-1",
            )
        )
        # A claims with token 1, then lease expires.
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                ("wa", time.time() - 1, 1, pub["outbox_id"]),
            )
            db.commit()
        # B recovers expired lease (pending) then drains — new fencing token.
        self.assertEqual(b.recover_inflight(only_expired=True)["requeued"], 1)
        t = threading.Thread(target=lambda: b.drain_outbox())
        t.start()
        time.sleep(0.05)
        with closing(sqlite3.connect(self.db)) as db:
            token = db.execute(
                "SELECT fencing_token, claimed_by FROM bus_outbox WHERE outbox_id=?",
                (pub["outbox_id"],),
            ).fetchone()
        self.assertEqual(token[1], "wb")
        self.assertGreaterEqual(int(token[0]), 2)
        # Stale A completion with old token must be fenced out while B still holds claim.
        ok = a._complete_outbox(
            outbox_id=int(pub["outbox_id"]),
            status="done",
            fencing_token=1,
        )
        self.assertFalse(ok)
        self.assertGreaterEqual(a.metrics()["fenced_rejects"], 1)
        hold.set()
        t.join(timeout=5)

    def test_lease_renewal_requires_matching_token(self):
        bus = SqliteEventBus(self.db, worker_id="w-renew", lease_seconds=30, auto_recover_on_start=False)
        pub = bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="dev",
                idempotency_key="ren-1",
            )
        )
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (bus.worker_id, time.time() + 5, 7, pub["outbox_id"]),
            )
            db.commit()
        bad = bus.renew_lease(int(pub["outbox_id"]), 6)
        self.assertFalse(bad["renewed"])
        good = bus.renew_lease(int(pub["outbox_id"]), 7)
        self.assertTrue(good["renewed"])
        self.assertGreaterEqual(bus.metrics()["lease_renewals"], 1)


class DurableDomainConsumerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(self.db, auto_recover_on_start=False)

    def tearDown(self):
        self.tmp.cleanup()

    def test_standard_consumers_persist_projection(self):
        reg = register_standard_consumers(self.bus)
        self.assertTrue(reg["placeholder_acks_forbidden"])
        self.assertTrue(reg["domain_consumers"])
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="nuc-1",
                idempotency_key="dom-1",
            )
        )
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(drained["delivered"], 1)
        snap = self.bus.store.projection_snapshot("infrastructure")
        items = snap.get("snapshot", {}).get("items") or []
        self.assertGreaterEqual(len(items), 1)
        policy = self.bus.store.projection_snapshot("policy")
        self.assertGreaterEqual(len(policy.get("snapshot", {}).get("items") or []), 1)

    def test_placeholder_ack_rejected_for_durable_consumer(self):
        self.bus.register_consumer(
            consumer_id="ph",
            handler=lambda e: {"ok": True},
            idempotency_key="reg-ph",
            require_durable_ack=True,
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="x",
                idempotency_key="ph-1",
            )
        )
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(drained["retried"], 1)
        self.assertGreaterEqual(self.bus.metrics()["placeholder_acks_rejected"], 1)


class CrossWorkerAggregateOrderingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_second_worker_cannot_claim_non_head(self):
        a = SqliteEventBus(self.db, worker_id="wa", lease_seconds=60, auto_recover_on_start=False)
        b = SqliteEventBus(self.db, worker_id="wb", lease_seconds=60, auto_recover_on_start=False)
        gate = threading.Event()
        order: list[int] = []

        def slow(event):
            seq = int(event.get("sequence") or 0)
            if seq == 1:
                gate.wait(timeout=2.0)
            order.append(seq)
            return {"ok": True, "persisted": True}

        a.register_consumer(consumer_id="ord", handler=slow, idempotency_key="reg-ord")
        b.register_consumer(consumer_id="ord", handler=slow, idempotency_key="reg-ord-b")
        for i in range(3):
            a.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="test",
                    subject="same-agg",
                    idempotency_key=f"xw-{i}",
                )
            )

        def drain_a():
            a.drain_outbox(max_batch=10)

        t = threading.Thread(target=drain_a)
        t.start()
        time.sleep(0.05)
        # While seq1 is processing on A, B must not claim seq2/3.
        claimed_b = b.drain_outbox(max_batch=10)
        self.assertEqual(claimed_b.get("claimed", 0), 0)
        gate.set()
        t.join(timeout=5)
        for _ in range(8):
            a.drain_outbox(max_batch=10)
            b.drain_outbox(max_batch=10)
            if len(order) >= 3:
                break
        self.assertEqual(order, [1, 2, 3])


class ActiveClaimShutdownTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-active",
            auto_recover_on_start=False,
            lease_seconds=60,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_shutdown_retains_active_handler_claim(self):
        started = threading.Event()
        release = threading.Event()

        def handler(event):
            started.set()
            release.wait(timeout=3.0)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(consumer_id="h", handler=handler, idempotency_key="reg-h")
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="act",
                idempotency_key="act-1",
            )
        )

        errors: list[BaseException] = []

        def drain():
            try:
                self.bus.drain_outbox()
            except BaseException as exc:  # pragma: no cover
                errors.append(exc)

        t = threading.Thread(target=drain)
        t.start()
        self.assertTrue(started.wait(timeout=2.0))
        self.bus.request_shutdown()
        # Active handler claim must remain processing (not released).
        self.assertEqual(self.bus.outbox_status_counts().get("processing"), 1)
        release.set()
        t.join(timeout=5)
        self.assertEqual(errors, [])
        # After handler finishes, row completes to done.
        self.assertEqual(self.bus.outbox_status_counts().get("done"), 1)


class ProductionEventBusEntrypointTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = str(Path(self.tmp.name) / "prod.db")

    def tearDown(self):
        self.tmp.cleanup()

    def test_bootstrap_lifecycle_verification(self):
        stack = bootstrap_production_event_bus(
            database=self.db,
            environ={"INFRAOPS_DEPLOYMENT": "test"},
        )
        self.assertTrue(stack["wired"])
        life = stack.get("lifecycle") or verify_eda_lifecycle(stack)
        self.assertTrue(life["ok"], life)
        self.assertTrue(life["fencing_enabled"])
        self.assertTrue(life["dispatcher_attached"])
        self.assertFalse(life["sandbox"])

    def test_agent_main_verify_eda_lifecycle_cli(self):
        import os
        from resolver.bootstrap import agent_main

        prev = {
            k: os.environ.get(k)
            for k in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_EVENT_BUS_DB", "INFRAOPS_ALLOW_PHYSICAL_WRITES")
        }
        try:
            os.environ["INFRAOPS_DEPLOYMENT"] = "test"
            os.environ["INFRAOPS_EVENT_BUS_DB"] = self.db
            os.environ.pop("INFRAOPS_ALLOW_PHYSICAL_WRITES", None)
            rc = agent_main.main(["--verify-eda-lifecycle"])
        finally:
            for key, value in prev.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
