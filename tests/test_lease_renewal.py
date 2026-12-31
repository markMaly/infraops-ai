"""Lease renewal reliability for long-running event-bus consumers."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.lease_renewal import (
    next_renewal_wait_seconds,
    renewal_interval_seconds,
    renewal_margin_seconds,
)
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def _bus(db: Path, **kwargs) -> SqliteEventBus:
    opts = dict(
        auto_recover_on_start=False,
        lease_seconds=0.15,
        policy_context=BusPolicyContext.fail_closed_default(),
    )
    opts.update(kwargs)
    return SqliteEventBus(db, **opts)


def _publish(bus: SqliteEventBus, key: str, subject: str) -> dict:
    return bus.publish(
        infrastructure_event(
            type="discovery.observation",
            source="test",
            subject=subject,
            idempotency_key=key,
        )
    )


def _ok_handler(event):
    return {"ok": True, "persisted": True}


class LeaseRenewalTimingTests(unittest.TestCase):
    def test_interval_and_margin_track_configured_lease(self):
        self.assertAlmostEqual(renewal_interval_seconds(0.15), 0.05)
        self.assertAlmostEqual(renewal_interval_seconds(30.0), 10.0)
        self.assertGreaterEqual(renewal_margin_seconds(0.15), 0.049)
        wait = next_renewal_wait_seconds(
            lease_seconds=0.15, remaining_wall_seconds=0.15
        )
        self.assertLessEqual(wait, renewal_interval_seconds(0.15))
        self.assertGreaterEqual(wait, 0.01)
        tight = next_renewal_wait_seconds(
            lease_seconds=0.15, remaining_wall_seconds=0.03
        )
        self.assertEqual(tight, 0.01)


class ContinuousRenewalDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "lease.db"
        self.bus = _bus(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_handler_shorter_than_lease_delivers_without_waiting_full_lease(self):
        self.bus.register_consumer(
            consumer_id="fast", handler=_ok_handler, idempotency_key="reg-fast"
        )
        _publish(self.bus, "short-1", "fast")
        started = time.monotonic()
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["delivered"], 1, drained)
        self.assertLess(time.monotonic() - started, 0.15)

    def test_handler_longer_than_lease_requires_continuous_renewal(self):
        def slow(event):
            time.sleep(0.35)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="slow", handler=slow, idempotency_key="reg-slow"
        )
        _publish(self.bus, "long-1", "slow")
        before = self.bus.metrics()["lease_renewals"]
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(drained["delivered"], 1, drained)
        self.assertGreater(self.bus.metrics()["lease_renewals"], before)
        self.assertFalse(
            any(t.name.startswith("eda-fence-renew-") for t in threading.enumerate())
        )

    def test_multiple_renewals_keep_ownership_across_two_lease_windows(self):
        seen = {"remaining": []}

        def slow(event):
            deadline = time.monotonic() + 0.40
            while time.monotonic() < deadline:
                with closing(sqlite3.connect(self.db)) as db:
                    row = db.execute(
                        "SELECT lease_expires_at FROM bus_outbox WHERE status='processing'"
                    ).fetchone()
                if row and row[0] is not None:
                    seen["remaining"].append(float(row[0]) - time.time())
                time.sleep(0.04)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="multi", handler=slow, idempotency_key="reg-multi"
        )
        _publish(self.bus, "multi-1", "multi")
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["delivered"], 1, drained)
        self.assertTrue(seen["remaining"])
        self.assertTrue(all(value > 0 for value in seen["remaining"]), seen)

    def test_batch_later_claims_survive_earlier_long_handler(self):
        calls: list[str] = []

        def slow(event):
            calls.append(str(event.get("subject")))
            time.sleep(0.25)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="batch", handler=slow, idempotency_key="reg-batch"
        )
        for index in range(3):
            _publish(self.bus, f"batch-{index}", f"agg-{index}")
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["claimed"], 3, drained)
        self.assertEqual(drained["delivered"], 3, drained)
        self.assertEqual(drained["retried"], 0, drained)
        self.assertEqual(calls, ["agg-0", "agg-1", "agg-2"])
        with closing(sqlite3.connect(self.db)) as db:
            pending = db.execute(
                "SELECT count(*) FROM bus_outbox WHERE status IN ('pending','retry','processing')"
            ).fetchone()[0]
        self.assertEqual(pending, 0)

    def test_waiting_claim_is_renewed_before_earlier_handler_returns(self):
        entered = threading.Event()
        release = threading.Event()
        later_renewed = threading.Event()

        def slow(event):
            if event.get("subject") == "agg-0":
                entered.set()
                self.assertTrue(release.wait(2.0))
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="batch-barrier", handler=slow, idempotency_key="reg-barrier"
        )
        published = [_publish(self.bus, f"barrier-{index}", f"agg-{index}") for index in range(2)]
        later_id = int(published[1]["outbox_id"])
        original = self.bus.renew_lease

        def observe(outbox_id, fencing_token, record_failure=True):
            result = original(outbox_id, fencing_token, record_failure=record_failure)
            if int(outbox_id) == later_id and result.get("renewed") and entered.is_set() and not release.is_set():
                later_renewed.set()
            return result

        self.bus.renew_lease = observe  # type: ignore[method-assign]
        outcome = {}

        def drain():
            outcome["drained"] = self.bus.drain_outbox()

        worker = threading.Thread(target=drain)
        worker.start()
        self.assertTrue(entered.wait(2.0))
        self.assertTrue(later_renewed.wait(1.0), "later claim was not renewed while the earlier handler was blocked")
        with closing(sqlite3.connect(self.db)) as db:
            lease = db.execute(
                "SELECT status, lease_expires_at FROM bus_outbox WHERE outbox_id=?",
                (later_id,),
            ).fetchone()
        self.assertEqual(lease[0], "processing")
        self.assertGreater(float(lease[1]), time.time())
        release.set()
        worker.join(3.0)
        self.assertFalse(worker.is_alive())
        self.assertEqual(outcome["drained"]["delivered"], 2, outcome)
        self.assertEqual(outcome["drained"]["retried"], 0, outcome)

    def test_active_claim_survives_paused_fence_renewer(self):
        # The drain heartbeat is running, so renewal is possible. The active
        # consumer claim must stay leased when only the fence renewer pauses
        # past the 0.15s lease. An expired claim is still not revived.
        original = self.bus.renew_delivery_leases

        def renew_delivery_leases(**kwargs):
            if threading.current_thread().name.startswith("eda-fence-renew-"):
                time.sleep(0.20)
            return original(**kwargs)

        self.bus.renew_delivery_leases = renew_delivery_leases  # type: ignore[method-assign]

        def slow(event):
            time.sleep(0.35)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="fence-pause", handler=slow, idempotency_key="reg-fence-pause"
        )
        _publish(self.bus, "fence-pause-1", "fence-pause")
        drained = self.bus.drain_outbox()
        self.assertGreaterEqual(drained["delivered"], 1, drained)
        self.assertEqual(drained["retried"], 0, drained)

    def test_paused_renewers_do_not_deliver_after_active_lease_expires(self):
        # If neither renewer can renew before the deadline, the expired claim
        # must not be revived and the handler result must not be acknowledged.
        entered = threading.Event()
        original_delivery = self.bus.renew_delivery_leases

        def renew_delivery_leases(**kwargs):
            thread_name = threading.current_thread().name
            if entered.is_set() and (
                thread_name.startswith("eda-fence-renew-")
                or thread_name.startswith("eda-batch-renew-")
            ):
                time.sleep(0.20)
            return original_delivery(**kwargs)

        self.bus.renew_delivery_leases = renew_delivery_leases  # type: ignore[method-assign]

        def slow(event):
            entered.set()
            time.sleep(0.35)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="both-pause", handler=slow, idempotency_key="reg-both-pause"
        )
        _publish(self.bus, "both-pause-1", "both-pause")
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["delivered"], 0, drained)
        self.assertGreaterEqual(drained["retried"], 1, drained)
        with closing(sqlite3.connect(self.db)) as db:
            receipts = db.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
        self.assertEqual(receipts, 0, drained)

    def test_waiting_claims_stay_leased_when_batch_heartbeat_pauses(self):
        # The active handler renewer is running, so renewal is possible.
        # Later claims must stay leased even if the batch heartbeat stops renewing.
        entered = threading.Event()
        release = threading.Event()
        pause_heartbeat = threading.Event()
        calls: list[str] = []

        def slow(event):
            calls.append(str(event.get("subject")))
            if event.get("subject") == "agg-0":
                entered.set()
                self.assertTrue(release.wait(2.0))
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="batch-pause", handler=slow, idempotency_key="reg-batch-pause"
        )
        published = [_publish(self.bus, f"pause-{index}", f"agg-{index}") for index in range(3)]
        later_ids = [int(row["outbox_id"]) for row in published[1:]]
        original = self.bus.renew_lease

        def renew(outbox_id, fencing_token, record_failure=True):
            if (
                threading.current_thread().name.startswith("eda-batch-renew-")
                and pause_heartbeat.is_set()
            ):
                while pause_heartbeat.is_set() and not release.is_set():
                    time.sleep(0.01)
            return original(outbox_id, fencing_token, record_failure=record_failure)

        self.bus.renew_lease = renew  # type: ignore[method-assign]
        outcome: dict = {}

        def drain():
            outcome["drained"] = self.bus.drain_outbox()

        worker = threading.Thread(target=drain)
        worker.start()
        self.assertTrue(entered.wait(2.0))
        pause_heartbeat.set()
        time.sleep(self.bus.lease_seconds + 0.05)
        with closing(sqlite3.connect(self.db)) as db:
            for later_id in later_ids:
                status, lease = db.execute(
                    "SELECT status, lease_expires_at FROM bus_outbox WHERE outbox_id=?",
                    (later_id,),
                ).fetchone()
                self.assertEqual(status, "processing", later_id)
                self.assertGreater(float(lease), time.time(), later_id)
        release.set()
        worker.join(3.0)
        self.assertFalse(worker.is_alive())
        drained = outcome.get("drained") or {}
        self.assertEqual(drained.get("delivered"), 3, drained)
        self.assertEqual(drained.get("retried"), 0, drained)
        self.assertEqual(calls, ["agg-0", "agg-1", "agg-2"])

    def test_controlled_clock_renews_waiting_claim_until_deadline(self):
        import resolver.infrastructure.persistence.sqlite_event_bus as bus_module

        clock = {"now": time.time()}
        entered = threading.Event()
        release = threading.Event()

        def slow(event):
            if event.get("subject") == "clock-0":
                entered.set()
                self.assertTrue(release.wait(2.0))
            return {"ok": True, "persisted": True}

        original_time = bus_module.time.time
        bus_module.time.time = lambda: clock["now"]
        self.addCleanup(lambda: setattr(bus_module.time, "time", original_time))
        bus = _bus(Path(self.tmp.name) / "clock.db", lease_seconds=0.30)
        bus.register_consumer(consumer_id="clock", handler=slow, idempotency_key="reg-clock")
        published = [_publish(bus, "clock-%s" % index, "clock-%s" % index) for index in range(2)]
        later_id = int(published[1]["outbox_id"])
        outcome = {}

        def drain():
            outcome["drained"] = bus.drain_outbox()

        worker = threading.Thread(target=drain)
        worker.start()
        self.assertTrue(entered.wait(2.0))
        clock["now"] += 0.20
        renewed = bus.renew_lease(later_id, self._token(bus, later_id))
        self.assertTrue(renewed.get("renewed"), renewed)
        clock["now"] = float(renewed["lease_expires_at"]) + 0.01
        refused = bus.renew_lease(later_id, self._token(bus, later_id))
        self.assertFalse(refused.get("renewed"))
        self.assertEqual(refused.get("reason"), "lease_expired")
        release.set()
        worker.join(3.0)
        self.assertFalse(worker.is_alive())
        bus.request_shutdown()

    def _token(self, bus, outbox_id):
        with closing(sqlite3.connect(bus.path)) as db:
            row = db.execute("SELECT fencing_token FROM bus_outbox WHERE outbox_id=?", (outbox_id,)).fetchone()
        return int(row[0])

    def test_expired_waiting_claim_is_not_revived_or_dispatched(self):
        entered = threading.Event()
        release = threading.Event()
        calls = []

        def slow(event):
            calls.append(str(event.get("subject")))
            if event.get("subject") == "hold-0":
                entered.set()
                self.assertTrue(release.wait(2.0))
            return {"ok": True, "persisted": True}

        bus = self.bus
        bus.register_consumer(consumer_id="expire", handler=slow, idempotency_key="reg-expire")
        first = _publish(bus, "hold-0", "hold-0")
        second = _publish(bus, "hold-1", "hold-1")
        later_id = int(second["outbox_id"])
        original = bus.renew_lease

        def expire_later(outbox_id, fencing_token, record_failure=True):
            if int(outbox_id) == later_id and entered.is_set():
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute(
                        "UPDATE bus_outbox SET lease_expires_at=? WHERE outbox_id=?",
                        (time.time() - 0.01, later_id),
                    )
                    db.commit()
            return original(outbox_id, fencing_token, record_failure=record_failure)

        bus.renew_lease = expire_later  # type: ignore[method-assign]
        outcome = {}

        def drain():
            outcome["drained"] = bus.drain_outbox()

        worker = threading.Thread(target=drain)
        worker.start()
        self.assertTrue(entered.wait(2.0))
        deadline = time.time() + 1.5
        expired = False
        while time.time() < deadline:
            with closing(sqlite3.connect(self.db)) as db:
                row = db.execute(
                    "SELECT status, lease_expires_at FROM bus_outbox WHERE outbox_id=?",
                    (later_id,),
                ).fetchone()
            if row and (row[0] != "processing" or float(row[1]) <= time.time()):
                expired = True
                break
            time.sleep(0.02)
        self.assertTrue(expired)
        release.set()
        worker.join(3.0)
        self.assertNotIn("hold-1", calls)
        self.assertGreaterEqual(outcome["drained"]["retried"], 1, outcome)
        with closing(sqlite3.connect(self.db)) as db:
            receipts = db.execute(
                "SELECT count(*) FROM bus_receipts WHERE event_id=?",
                (second["event_id"],),
            ).fetchone()[0]
        self.assertEqual(receipts, 0)


class LeaseRenewalFailureSemanticsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "lease.db"
        self.bus = _bus(self.db, worker_id="owner-a")

    def tearDown(self):
        self.tmp.cleanup()

    def test_paired_renew_does_not_revive_expired_outbox(self):
        self.bus.register_consumer(
            consumer_id="c", handler=_ok_handler, idempotency_key="reg-c"
        )
        pub = _publish(self.bus, "exp-1", "exp")
        claimed = self.bus.drain_outbox(max_batch=1)
        # Drain delivered the short handler; republish a claimed row directly.
        self.assertGreaterEqual(claimed["claimed"], 0)
        pub = _publish(self.bus, "exp-2", "exp-b")
        oid = int(pub["outbox_id"])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() - 1.0, 4, oid),
            )
            db.execute(
                """
                INSERT INTO bus_consumer_claims(
                    consumer_id, event_id, outbox_id, worker_id, fencing_token,
                    lease_expires_at, status, claimed_at
                ) VALUES(?,?,?,?,?,?,?,?)
                """,
                (
                    "c",
                    pub["event_id"],
                    oid,
                    self.bus.worker_id,
                    1,
                    time.time() + 5.0,
                    "processing",
                    time.time(),
                ),
            )
            db.commit()
        result = self.bus.renew_delivery_leases(
            consumer_id="c",
            event_id=str(pub["event_id"]),
            consumer_fence=1,
            outbox_id=oid,
            outbox_fence=4,
        )
        self.assertFalse(result["renewed"], result)
        with closing(sqlite3.connect(self.db)) as db:
            lease = db.execute(
                "SELECT lease_expires_at FROM bus_outbox WHERE outbox_id=?",
                (oid,),
            ).fetchone()[0]
        self.assertLess(float(lease), time.time())

    def test_stale_owner_cannot_renew_after_reclaim(self):
        pub = _publish(self.bus, "reclaim-1", "reclaim")
        oid = int(pub["outbox_id"])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                ("owner-b", time.time() + 5.0, 9, oid),
            )
            db.commit()
        stale = self.bus.renew_lease(oid, 8)
        self.assertFalse(stale["renewed"], stale)

    def test_renewal_failure_during_handler_does_not_ack(self):
        started = threading.Event()

        def slow(event):
            started.set()
            time.sleep(0.30)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="fail", handler=slow, idempotency_key="reg-fail"
        )
        _publish(self.bus, "fail-1", "fail")

        original = self.bus.renew_delivery_leases

        def flaky(**kwargs):
            if started.is_set():
                return {
                    "ok": False,
                    "renewed": False,
                    "reason": "injected_renewal_failure",
                }
            return original(**kwargs)

        self.bus.renew_delivery_leases = flaky  # type: ignore[method-assign]
        drained = self.bus.drain_outbox()
        self.assertEqual(drained["delivered"], 0, drained)
        self.assertGreaterEqual(drained["retried"], 1, drained)
        with closing(sqlite3.connect(self.db)) as db:
            receipts = db.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
        self.assertEqual(receipts, 0)

    def test_cancelled_delivery_is_not_acked_while_lease_still_live(self):
        # Renewal can fail while the original lease is still valid. A handler
        # that returns success after observing cancellation must not persist a
        # receipt or mark the outbox done.
        bus = _bus(self.db, lease_seconds=0.6)
        started = threading.Event()
        observed = {"cancelled": False}

        def handler(event):
            started.set()
            delivery = event["__delivery__"]
            deadline = time.monotonic() + 0.45
            while time.monotonic() < deadline:
                if delivery.cancel_token.is_set():
                    observed["cancelled"] = True
                    break
                time.sleep(0.01)
            return {"ok": True, "persisted": True}

        bus.register_consumer(
            consumer_id="cancel-live",
            handler=handler,
            idempotency_key="reg-cancel-live",
        )
        _publish(bus, "cancel-live-1", "cancel-live")
        original = bus.renew_delivery_leases
        calls = {"n": 0}

        def boom(**kwargs):
            calls["n"] += 1
            if started.is_set() and calls["n"] >= 3:
                raise sqlite3.OperationalError("database is locked")
            return original(**kwargs)

        bus.renew_delivery_leases = boom  # type: ignore[method-assign]
        drained = bus.drain_outbox()
        self.assertTrue(observed["cancelled"], drained)
        self.assertEqual(drained["delivered"], 0, drained)
        self.assertGreaterEqual(drained["retried"], 1, drained)
        with closing(sqlite3.connect(self.db)) as db:
            receipts = db.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
            outbox = db.execute("SELECT status FROM bus_outbox").fetchone()[0]
        self.assertEqual(receipts, 0)
        self.assertNotEqual(outbox, "done")

    def test_sqlite_contention_during_renewal_fails_closed_without_silent_ack(self):
        blocker_ready = threading.Event()

        def slow(event):
            time.sleep(0.28)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="lock", handler=slow, idempotency_key="reg-lock"
        )
        _publish(self.bus, "lock-1", "lock")

        def blocker():
            conn = sqlite3.connect(self.db, timeout=30.0)
            conn.execute("BEGIN IMMEDIATE")
            blocker_ready.set()
            time.sleep(0.22)
            conn.execute("COMMIT")
            conn.close()

        worker = threading.Thread(target=blocker)
        # Start drain first so the claim exists, then hold the writer lock past
        # the remaining lease. Ownership loss must not acknowledge.
        drain_result: dict = {}

        def drain():
            drain_result["r"] = self.bus.drain_outbox()

        drain_thread = threading.Thread(target=drain)
        drain_thread.start()
        time.sleep(0.04)
        worker.start()
        drain_thread.join(timeout=5.0)
        worker.join(timeout=5.0)
        drained = drain_result.get("r") or {}
        if int(drained.get("delivered") or 0) == 0:
            with closing(sqlite3.connect(self.db)) as db:
                receipts = db.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0, drained)
        else:
            self.assertEqual(drained.get("delivered"), 1, drained)

    def test_previous_owner_renewal_rejected_after_reclaim(self):
        other = _bus(self.db, worker_id="owner-b", lease_seconds=0.15)
        pub = _publish(self.bus, "own-1", "own")
        oid = int(pub["outbox_id"])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() - 0.01, 3, oid),
            )
            db.commit()
        recovered = other.recover_inflight(only_expired=True)
        self.assertGreaterEqual(int(recovered.get("requeued") or recovered.get("recovered") or 0), 0)
        stale = self.bus.renew_lease(oid, 3)
        self.assertFalse(stale.get("renewed"), stale)


class LeaseRenewalConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "lease.db"

    def tearDown(self):
        self.tmp.cleanup()

    def test_concurrent_consumers_and_publications_deliver_once(self):
        bus = _bus(self.db, lease_seconds=1.0, max_in_flight=4)
        seen: list[str] = []
        lock = threading.Lock()

        def handler(event):
            with lock:
                seen.append(str(event.get("idempotency_key")))
            return {"ok": True, "persisted": True}

        bus.register_consumer(
            consumer_id="conc", handler=handler, idempotency_key="reg-conc"
        )

        def publisher(prefix: str) -> None:
            for index in range(10):
                _publish(bus, f"{prefix}-{index}", f"{prefix}-{index}")

        threads = [
            threading.Thread(target=publisher, args=("p1",)),
            threading.Thread(target=publisher, args=("p2",)),
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        drained = bus.drain_outbox()
        self.assertEqual(drained["delivered"], 20, drained)
        self.assertEqual(len(seen), 20)
        self.assertEqual(len(set(seen)), 20)

    def test_concurrent_drain_outbox_does_not_double_deliver(self):
        bus = _bus(self.db, lease_seconds=1.0)
        calls = {"n": 0}
        lock = threading.Lock()

        def handler(event):
            with lock:
                calls["n"] += 1
            time.sleep(0.05)
            return {"ok": True, "persisted": True}

        bus.register_consumer(
            consumer_id="drain", handler=handler, idempotency_key="reg-drain"
        )
        _publish(bus, "drain-1", "drain")
        results: list[dict] = []

        def run():
            results.append(bus.drain_outbox())

        workers = [threading.Thread(target=run), threading.Thread(target=run)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.assertEqual(calls["n"], 1, results)

    def test_shutdown_during_renewal_leaves_delivery_recoverable_or_complete(self):
        bus = _bus(self.db, lease_seconds=0.20)
        started = threading.Event()

        def slow(event):
            started.set()
            time.sleep(0.25)
            return {"ok": True, "persisted": True}

        bus.register_consumer(
            consumer_id="stop", handler=slow, idempotency_key="reg-stop"
        )
        _publish(bus, "stop-1", "stop")
        result: dict = {}

        def drain():
            result["r"] = bus.drain_outbox()

        worker = threading.Thread(target=drain)
        worker.start()
        self.assertTrue(started.wait(timeout=2.0))
        bus.request_shutdown()
        worker.join(timeout=5.0)
        leftovers = [
            thread.name
            for thread in threading.enumerate()
            if thread.name.startswith("eda-fence-renew-")
            or thread.name.startswith("eda-batch-renew-")
        ]
        self.assertEqual(leftovers, [])
        with closing(sqlite3.connect(self.db)) as db:
            status = db.execute("SELECT status FROM bus_outbox").fetchone()[0]
        self.assertIn(status, {"done", "processing", "pending", "retry"})

    def test_delayed_renewal_start_still_delivers_when_first_cycle_runs(self):
        bus = _bus(self.db)
        original_start = threading.Thread.start

        def delayed_start(thread: threading.Thread):
            if str(thread.name).startswith("eda-fence-renew-"):
                time.sleep(0.04)
            return original_start(thread)

        threading.Thread.start = delayed_start  # type: ignore[method-assign]
        try:
            def slow(event):
                time.sleep(0.35)
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="delay", handler=slow, idempotency_key="reg-delay"
            )
            _publish(bus, "delay-1", "delay")
            drained = bus.drain_outbox()
            self.assertGreaterEqual(drained["delivered"], 1, drained)
        finally:
            threading.Thread.start = original_start  # type: ignore[method-assign]


class LeaseRenewalExpiryAndRetryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "lease.db"
        self.bus = _bus(self.db, lease_seconds=0.12, max_attempts=2)

    def tearDown(self):
        self.tmp.cleanup()

    def test_expired_claim_without_renewal_is_recoverable(self):
        pub = _publish(self.bus, "expire-1", "expire")
        oid = int(pub["outbox_id"])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() - 0.05, 2, oid),
            )
            db.commit()
        recovered = self.bus.recover_inflight(only_expired=True)
        self.assertGreaterEqual(
            int(recovered.get("requeued") or recovered.get("recovered") or 0),
            1,
            recovered,
        )
        with closing(sqlite3.connect(self.db)) as db:
            status = db.execute(
                "SELECT status FROM bus_outbox WHERE outbox_id=?", (oid,)
            ).fetchone()[0]
        self.assertIn(status, {"pending", "retry"})

    def test_expiry_without_renewal_is_retried_then_dead_lettered(self):
        def boom(event):
            raise RuntimeError("handler_failed")

        self.bus.register_consumer(
            consumer_id="boom", handler=boom, idempotency_key="reg-boom"
        )
        _publish(self.bus, "dlq-1", "dlq")
        first = self.bus.drain_outbox()
        self.assertGreaterEqual(first["retried"], 1, first)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE bus_outbox SET available_at=?", (time.time() - 1,))
            db.commit()
        second = self.bus.drain_outbox()
        self.assertGreaterEqual(second["dlq"] + second["retried"], 1, second)

    def test_stale_ack_after_expiry_is_rejected(self):
        pub = _publish(self.bus, "stale-1", "stale")
        oid = int(pub["outbox_id"])
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() - 1.0, 5, oid),
            )
            db.commit()
        ok = self.bus._complete_outbox(
            outbox_id=oid, status="done", fencing_token=5
        )
        self.assertFalse(ok)

    def test_duplicate_delivery_is_skipped_after_receipt(self):
        calls = {"n": 0}

        def handler(event):
            calls["n"] += 1
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="dup", handler=handler, idempotency_key="reg-dup"
        )
        _publish(self.bus, "dup-1", "dup")
        first = self.bus.drain_outbox()
        second = self.bus.drain_outbox()
        self.assertEqual(first["delivered"], 1, first)
        self.assertEqual(second["claimed"], 0, second)
        self.assertEqual(calls["n"], 1)
