"""Fenced event-bus effects, lease renewal and dead-letter authorization."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.compensation_evidence import HermeticCompensationVerifier
from resolver.domain.contracts.delivery_fence import LeaseCancelledError
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.projection_effects import policy_observe_effect
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from tests.helpers.bus_policy_fixtures import trusted_policy


def trusted(**overrides) -> BusPolicyContext:
    return trusted_policy(
        caller="tester",
        operators=["tester", "round7_op"],
        **overrides,
    )


class Eda026FreshTimeAfterLockTests(unittest.TestCase):
    def test_renew_uses_time_after_write_lock_under_contention(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, lease_seconds=0.2
            )
            pub = bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r7-026-1",
                )
            )
            oid = int(pub["outbox_id"])
            # Almost-expired lease; contention delay must not renew with stale pre-lock now.
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    (bus.worker_id, time.time() + 0.05, 7, oid),
                )
                conn.commit()

            blocker_ready = threading.Event()
            renew_done = threading.Event()
            result_box: dict = {}

            def blocker():
                conn = sqlite3.connect(db, timeout=30.0)
                conn.execute("BEGIN IMMEDIATE")
                blocker_ready.set()
                time.sleep(0.12)  # hold lock past lease expiry
                conn.execute("COMMIT")
                conn.close()

            def renew():
                blocker_ready.wait(timeout=2.0)
                result_box["r"] = bus.renew_lease(oid, 7)
                renew_done.set()

            t1 = threading.Thread(target=blocker)
            t2 = threading.Thread(target=renew)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertTrue(renew_done.is_set())
            self.assertFalse(result_box["r"].get("renewed"), msg=result_box)
            self.assertEqual(result_box["r"].get("reason"), "lease_expired")

    def test_complete_outbox_rejects_expired_after_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, worker_id="w", auto_recover_on_start=False)
            pub = bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r7-026-2",
                )
            )
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    (bus.worker_id, time.time() - 1.0, 3, pub["outbox_id"]),
                )
                conn.commit()
            ok = bus._complete_outbox(
                outbox_id=int(pub["outbox_id"]), status="done", fencing_token=3
            )
            self.assertFalse(ok)


class Eda027IndependentFenceTests(unittest.TestCase):
    def test_outbox_renew_does_not_update_consumer_claims_by_outbox_fence(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, lease_seconds=30.0
            )
            pub = bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r7-027-1",
                )
            )
            oid = int(pub["outbox_id"])
            # Divergent fences: outbox=5, consumer claim=99
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    (bus.worker_id, time.time() + 30, 5, oid),
                )
                conn.execute(
                    """
                    INSERT INTO bus_consumer_claims(
                        consumer_id, event_id, outbox_id, worker_id, fencing_token,
                        lease_expires_at, status, claimed_at, completed_at
                    ) VALUES(?,?,?,?,?,?, 'processing', ?, NULL)
                    """,
                    (
                        "c1",
                        pub["event_id"],
                        oid,
                        bus.worker_id,
                        99,
                        time.time() + 10,
                        time.time(),
                    ),
                )
                conn.commit()
            before = None
            with closing(sqlite3.connect(db)) as conn, conn:
                before = conn.execute(
                    "SELECT lease_expires_at, fencing_token FROM bus_consumer_claims "
                    "WHERE consumer_id='c1'"
                ).fetchone()
            renewed = bus.renew_lease(oid, 5)
            self.assertTrue(renewed.get("renewed"))
            with closing(sqlite3.connect(db)) as conn, conn:
                after = conn.execute(
                    "SELECT lease_expires_at, fencing_token FROM bus_consumer_claims "
                    "WHERE consumer_id='c1'"
                ).fetchone()
            self.assertEqual(after[1], 99, msg="consumer fence must stay independent")
            self.assertEqual(
                after[0],
                before[0],
                msg="outbox renew must not rewrite consumer claim lease via outbox fence",
            )


class Eda028TypedEffectOutcomeTests(unittest.TestCase):
    def test_failed_effect_does_not_finalize_or_leave_success_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
                allow_test_faults=True,
            )

            def handler(event):
                ctx = event["__delivery__"]

                def effect(port):
                    return {"ok": False, "status": "business_failed", "persisted": False}

                return ctx.run_protected(effect)

            bus.register_consumer(
                consumer_id="pol",
                handler=handler,
                idempotency_key="reg-pol",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            pub = bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r7-028-1",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
                ).fetchone()[0]
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                claim = conn.execute(
                    "SELECT status FROM bus_consumer_claims WHERE event_id=?",
                    (pub["event_id"],),
                ).fetchone()
            self.assertEqual(items, 0)
            self.assertEqual(receipts, 0)
            self.assertTrue(claim is None or claim[0] != "completed")
            statuses = [r.get("status") for r in (drained.get("results") or [])]
            self.assertTrue(any(s == "error" for s in statuses), msg=drained)

    def test_empty_effect_rejected_before_finalize(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )

            def handler(event):
                ctx = event["__delivery__"]

                def effect(port):
                    return {}

                try:
                    return ctx.run_protected(effect)
                except Exception as exc:
                    raise LeaseCancelledError(f"effect_rejected:{exc}") from exc

            bus.register_consumer(
                consumer_id="pol",
                handler=handler,
                idempotency_key="reg-pol",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r7-028-2",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0)
            statuses = [r.get("status") for r in (drained.get("results") or [])]
            self.assertTrue(any(s == "error" for s in statuses))


class Sec002TrustedDlqResolveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w",
            auto_recover_on_start=False,
            allow_test_faults=True,
            max_attempts=1,
            base_backoff_seconds=0.001,
            policy_context=trusted(),
        )
        self.verifier = HermeticCompensationVerifier(accept_as_actual_proof=True)
        self.bus.set_compensation_verifier(self.verifier)

    def tearDown(self):
        self.tmp.cleanup()

    def _to_dlq(self) -> str:
        self.bus.register_consumer(
            consumer_id="ord",
            handler=lambda e: (_ for _ in ()).throw(RuntimeError("boom")),
            idempotency_key="reg-ord",
        )
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="t",
                subject="agg",
                idempotency_key="r7-sec-1",
            )
        )
        self.bus.drain_outbox()
        return pub["event_id"]

    def test_fabricated_auth_rejected(self):
        eid = self._to_dlq()
        with self.assertRaises(ValueError):
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="approved_skip",
                reason="skip",
                authorized_by="attacker",
                auth_source="fabricated",
            )

    def test_compensated_requires_evidence(self):
        eid = self._to_dlq()
        with self.assertRaises(ValueError):
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="compensated",
                reason="fixed elsewhere",
                authorized_by="tester",
                auth_source="hermetic_test",
            )
        evidence = self.verifier.issue(
            event_id=eid,
            operator="tester",
            outcome="compensated",
            ticket="INC-1",
        )
        out = self.bus.resolve_dlq(
            event_id=eid,
            resolution_type="compensated",
            reason="fixed elsewhere",
            authorized_by="tester",
            auth_source="hermetic_test",
            compensation_evidence=evidence,
        )
        self.assertTrue(out.get("ok"))
        with closing(sqlite3.connect(self.db)) as conn, conn:
            row = conn.execute(
                "SELECT resolution_type, compensation_evidence FROM bus_dlq_resolutions "
                "WHERE event_id=?",
                (eid,),
            ).fetchone()
        self.assertEqual(row[0], "compensated")
        self.assertIn("INC-1", row[1] or "")


class Eda024EmptyConsumerIdsTests(unittest.TestCase):
    def test_replay_empty_consumer_ids_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, auto_recover_on_start=False)
            bus.register_consumer(
                consumer_id="c",
                handler=lambda e: {"ok": True, "persisted": True},
                idempotency_key="reg-c",
            )
            bus.store.append(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r7-024-1",
                )
            )
            result = bus.replay(consumer_ids=[])
            self.assertFalse(result.get("ok"))
            self.assertEqual(result.get("status"), "no_replay_consumers")


class Arch005NoRawSqliteTests(unittest.TestCase):
    def test_protected_port_hides_raw_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            saw = {"err": None, "has_inject": None}

            def handler(event):
                ctx = event["__delivery__"]

                def effect(port):
                    saw["has_inject"] = hasattr(port, "inject_test_fault")
                    try:
                        _ = port.db
                    except Exception as exc:
                        saw["err"] = exc
                        raise
                    return port.apply_projection(
                        "policy", event, effect_overlay=policy_observe_effect(event)
                    )

                return ctx.run_protected(effect)

            bus.register_consumer(
                consumer_id="pol",
                handler=handler,
                idempotency_key="reg-pol",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r7-arch-1",
                )
            )
            bus.drain_outbox()
            self.assertIsNotNone(saw["err"])
            self.assertIn("raw_sqlite", str(saw["err"]).lower())
            # Prod UoW (allow_test_faults=False) must not expose inject_test_fault.
            self.assertFalse(saw["has_inject"])


if __name__ == "__main__":
    unittest.main()
