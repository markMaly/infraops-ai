"""Real-time Event Bus batch delivery stress. Failures are not ignored."""
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def _percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((pct / 100) * (len(ordered) - 1)))))
    return ordered[index]


class EventBusBatchStressTests(unittest.TestCase):
    def test_batch_delivery_stress_reports_zero_loss_and_duplicates(self):
        if os.environ.get("INFRAOPS_EVENT_BUS_STRESS") != "1":
            self.skipTest("set INFRAOPS_EVENT_BUS_STRESS=1 to run the 1000-delivery stress")
        repetitions = 1000
        delivered = 0
        lost = 0
        duplicates = 0
        retries = 0
        unexpected_expiry = 0
        renewal_latencies = []
        scheduling_delays = []
        leaks_before = {thread.ident for thread in threading.enumerate() if thread.name.startswith("eda-")}
        with tempfile.TemporaryDirectory() as tmp:
            for index in range(repetitions):
                db = Path(tmp) / ("batch-%s.db" % index)
                bus = SqliteEventBus(
                    db, auto_recover_on_start=False, lease_seconds=0.15,
                    policy_context=BusPolicyContext.fail_closed_default(),
                    worker_id="stress-%s" % index,
                )
                seen = []

                def handler(event, seen=seen):
                    seen.append(event.get("idempotency_key"))
                    time.sleep(0.02)
                    return {"ok": True, "persisted": True}

                bus.register_consumer(consumer_id="batch", handler=handler, idempotency_key="reg-%s" % index)
                original = bus.renew_lease

                def timed(outbox_id, fencing_token, record_failure=True, original=original):
                    started = time.perf_counter()
                    result = original(outbox_id, fencing_token, record_failure=record_failure)
                    renewal_latencies.append(time.perf_counter() - started)
                    return result

                bus.renew_lease = timed
                for item in range(3):
                    bus.publish(infrastructure_event(
                        type="discovery.observation", source="stress", subject="agg-%s" % item,
                        idempotency_key="stress-%s-%s" % (index, item),
                    ))
                started = time.perf_counter()
                drained = bus.drain_outbox()
                scheduling_delays.append(time.perf_counter() - started)
                delivered += int(drained.get("delivered") or 0)
                retries += int(drained.get("retried") or 0)
                if drained.get("delivered") != 3:
                    unexpected_expiry += 1
                if len(seen) != len(set(seen)):
                    duplicates += 1
                with closing(sqlite3.connect(bus.bus_path)) as conn:
                    unfinished = conn.execute(
                        "SELECT count(*) FROM bus_outbox WHERE status IN ('pending','retry','processing')"
                    ).fetchone()[0]
                    receipts = conn.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
                self.assertEqual(receipts, 3, (index, drained))
                self.assertEqual(len(seen), 3, (index, drained))
                lost += unfinished
                bus.request_shutdown()
        leaks_after = [thread.name for thread in threading.enumerate() if thread.name.startswith("eda-") and thread.ident not in leaks_before and thread.is_alive()]
        report = {
            "repetitions": repetitions,
            "successful_deliveries": delivered,
            "retries": retries,
            "lost_events": lost,
            "duplicate_committed_effects": duplicates,
            "unexpected_lease_expirations": unexpected_expiry,
            "thread_leaks": leaks_after,
            "renewal_p50_ms": None if not renewal_latencies else round(_percentile(renewal_latencies, 50) * 1000, 3),
            "renewal_p95_ms": None if not renewal_latencies else round(_percentile(renewal_latencies, 95) * 1000, 3),
            "renewal_p99_ms": None if not renewal_latencies else round(_percentile(renewal_latencies, 99) * 1000, 3),
            "max_scheduling_delay_s": None if not scheduling_delays else round(max(scheduling_delays), 4),
        }
        Path("/tmp/event-bus-batch-stress.json").write_text(__import__("json").dumps(report), encoding="utf-8")
        self.assertEqual(lost, 0, report)
        self.assertEqual(duplicates, 0, report)
        self.assertEqual(unexpected_expiry, 0, report)
        self.assertEqual(delivered, repetitions * 3, report)
        self.assertEqual(leaks_after, [], report)

    def test_long_handler_batch_stress_keeps_waiting_claims(self):
        if os.environ.get("INFRAOPS_EVENT_BUS_STRESS") != "1":
            self.skipTest("set INFRAOPS_EVENT_BUS_STRESS=1 to run the long-handler stress")
        repetitions = 1000
        delivered = 0
        lost = 0
        duplicates = 0
        retries = 0
        unexpected_expiry = 0
        renewal_latencies = []
        leaks_before = {thread.ident for thread in threading.enumerate() if thread.name.startswith("eda-")}
        with tempfile.TemporaryDirectory() as tmp:
            for index in range(repetitions):
                db = Path(tmp) / ("long-%s.db" % index)
                bus = SqliteEventBus(
                    db, auto_recover_on_start=False, lease_seconds=0.15,
                    policy_context=BusPolicyContext.fail_closed_default(),
                    worker_id="long-%s" % index,
                )
                seen = []

                def handler(event, seen=seen):
                    seen.append(event.get("idempotency_key"))
                    time.sleep(0.25)
                    return {"ok": True, "persisted": True}

                bus.register_consumer(consumer_id="long", handler=handler, idempotency_key="long-reg-%s" % index)
                original = bus.renew_lease

                def timed(outbox_id, fencing_token, record_failure=True, original=original):
                    started = time.perf_counter()
                    result = original(outbox_id, fencing_token, record_failure=record_failure)
                    renewal_latencies.append(time.perf_counter() - started)
                    return result

                bus.renew_lease = timed
                for item in range(3):
                    bus.publish(infrastructure_event(
                        type="discovery.observation", source="stress", subject="agg-%s" % item,
                        idempotency_key="long-%s-%s" % (index, item),
                    ))
                drained = bus.drain_outbox()
                delivered += int(drained.get("delivered") or 0)
                retries += int(drained.get("retried") or 0)
                if drained.get("delivered") != 3:
                    unexpected_expiry += 1
                if len(seen) != len(set(seen)):
                    duplicates += 1
                with closing(sqlite3.connect(bus.bus_path)) as conn:
                    unfinished = conn.execute(
                        "SELECT count(*) FROM bus_outbox WHERE status IN ('pending','retry','processing')"
                    ).fetchone()[0]
                    receipts = conn.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
                self.assertEqual(receipts, 3, (index, drained))
                self.assertEqual(len(seen), 3, (index, drained))
                lost += unfinished
                bus.request_shutdown()
        leaks_after = [thread.name for thread in threading.enumerate() if thread.name.startswith("eda-") and thread.ident not in leaks_before and thread.is_alive()]
        report = {
            "repetitions": repetitions,
            "handler_seconds": 0.25,
            "lease_seconds": 0.15,
            "successful_deliveries": delivered,
            "retries": retries,
            "lost_events": lost,
            "duplicate_committed_effects": duplicates,
            "unexpected_lease_expirations": unexpected_expiry,
            "thread_leaks": leaks_after,
            "renewal_p50_ms": None if not renewal_latencies else round(_percentile(renewal_latencies, 50) * 1000, 3),
            "renewal_p95_ms": None if not renewal_latencies else round(_percentile(renewal_latencies, 95) * 1000, 3),
            "renewal_p99_ms": None if not renewal_latencies else round(_percentile(renewal_latencies, 99) * 1000, 3),
        }
        Path("/tmp/event-bus-long-handler-stress.json").write_text(__import__("json").dumps(report), encoding="utf-8")
        self.assertEqual(lost, 0, report)
        self.assertEqual(duplicates, 0, report)
        self.assertEqual(unexpected_expiry, 0, report)
        self.assertEqual(delivered, repetitions * 3, report)
        self.assertEqual(leaks_after, [], report)

    def test_concurrent_workers_do_not_duplicate_committed_effects(self):
        if os.environ.get("INFRAOPS_EVENT_BUS_STRESS") != "1":
            self.skipTest("set INFRAOPS_EVENT_BUS_STRESS=1 to run concurrent worker stress")
        scenarios = 100
        duplicates = 0
        lost = 0
        with tempfile.TemporaryDirectory() as tmp:
            for index in range(scenarios):
                db = Path(tmp) / ("workers-%s.db" % index)
                effects = []
                lock = threading.Lock()

                def make_bus(worker):
                    bus = SqliteEventBus(
                        db, auto_recover_on_start=False, lease_seconds=0.4,
                        policy_context=BusPolicyContext.fail_closed_default(),
                        worker_id=worker,
                    )

                    def handler(event):
                        with lock:
                            effects.append(event.get("idempotency_key"))
                        return {"ok": True, "persisted": True}

                    bus.register_consumer(consumer_id="shared", handler=handler, idempotency_key="shared-reg")
                    return bus

                publisher = make_bus("pub-%s" % index)
                for item in range(4):
                    publisher.publish(infrastructure_event(
                        type="discovery.observation", source="stress", subject="job-%s" % item,
                        idempotency_key="job-%s-%s" % (index, item),
                    ))
                workers = [make_bus("w-%s-%s" % (index, n)) for n in range(2)]

                def drain(bus):
                    deadline = time.time() + 4
                    while time.time() < deadline:
                        bus.drain_outbox()
                        with closing(sqlite3.connect(bus.bus_path)) as conn:
                            unfinished = conn.execute(
                                "SELECT count(*) FROM bus_outbox WHERE status IN ('pending','retry','processing')"
                            ).fetchone()[0]
                        if unfinished == 0:
                            return

                threads = [threading.Thread(target=drain, args=(bus,)) for bus in workers]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(6)
                if len(effects) != len(set(effects)):
                    duplicates += 1
                with closing(sqlite3.connect(publisher.bus_path)) as conn:
                    receipts = conn.execute("SELECT count(*) FROM bus_receipts").fetchone()[0]
                    unfinished = conn.execute(
                        "SELECT count(*) FROM bus_outbox WHERE status IN ('pending','retry','processing')"
                    ).fetchone()[0]
                if receipts != 4 or unfinished:
                    lost += 1
                for bus in workers + [publisher]:
                    bus.request_shutdown()
        report = {"scenarios": scenarios, "duplicate_committed_effects": duplicates, "lost_events": lost}
        Path("/tmp/event-bus-worker-stress.json").write_text(__import__("json").dumps(report), encoding="utf-8")
        self.assertEqual(duplicates, 0, report)
        self.assertEqual(lost, 0, report)
