"""Event-bus lease recovery, protected effects and caller-bound authorization."""
from __future__ import annotations

import inspect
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
        operators=["tester", "round8_op"],
        **overrides,
    )


def _blocker(db_path: Path, hold_s: float, ready: threading.Event) -> None:
    conn = sqlite3.connect(db_path, timeout=30.0)
    conn.execute("BEGIN IMMEDIATE")
    ready.set()
    time.sleep(hold_s)
    conn.execute("COMMIT")
    conn.close()


class Eda026OwnershipFreshTimePathsTests(unittest.TestCase):
    def test_finalize_rejects_expired_after_lock_contention(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, worker_id="w", auto_recover_on_start=False)
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    """
                    INSERT INTO bus_consumer_claims(
                        consumer_id, event_id, outbox_id, worker_id, fencing_token,
                        lease_expires_at, status, claimed_at, completed_at
                    ) VALUES(?,?,?,?,?,?, 'processing', ?, NULL)
                    """,
                    ("c1", "e1", None, bus.worker_id, 3, time.time() + 0.05, time.time()),
                )
                conn.commit()

            ready = threading.Event()
            box: dict = {}

            def finalize():
                ready.wait(timeout=2.0)
                box["r"] = bus._finalize_consumer_delivery(
                    consumer_id="c1",
                    event_id="e1",
                    fencing_token=3,
                    sequence=1,
                    group="default",
                )

            t1 = threading.Thread(target=_blocker, args=(db, 0.12, ready))
            t2 = threading.Thread(target=finalize)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertFalse(box["r"].get("ok"), msg=box)
            self.assertEqual(box["r"].get("status"), "claim_finalize_rejected")
            with closing(sqlite3.connect(db)) as conn, conn:
                status = conn.execute(
                    "SELECT status FROM bus_consumer_claims WHERE event_id='e1'"
                ).fetchone()[0]
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(status, "processing")
            self.assertEqual(receipts, 0)

    def test_drain_claims_when_available_matures_during_lock_wait(self):
        """Stale pre-lock now would skip; post-lock now must claim (EDA-026)."""
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            bus.register_consumer(
                consumer_id="c",
                handler=lambda e: e["__delivery__"].run_protected(
                    lambda port: port.apply_projection(
                        "policy", e, effect_overlay=policy_observe_effect(e)
                    )
                ),
                idempotency_key="reg-c",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            pub = bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r8-026-drain",
                )
            )
            future = time.time() + 0.08
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET available_at=?, status='pending', "
                    "claimed_by=NULL, lease_expires_at=NULL WHERE outbox_id=?",
                    (future, pub["outbox_id"]),
                )
                conn.commit()

            ready = threading.Event()
            box: dict = {}

            def drain():
                ready.wait(timeout=2.0)
                box["r"] = bus.drain_outbox()

            t1 = threading.Thread(target=_blocker, args=(db, 0.12, ready))
            t2 = threading.Thread(target=drain)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            with closing(sqlite3.connect(db)) as conn, conn:
                row = conn.execute(
                    "SELECT status FROM bus_outbox WHERE outbox_id=?",
                    (pub["outbox_id"],),
                ).fetchone()
            self.assertEqual(row[0], "done", msg=box)
            self.assertGreaterEqual(box["r"].get("delivered", 0), 1)

    def test_recover_reclaims_foreign_lease_expired_during_lock_wait(self):
        """Stale pre-lock now would leave expired foreign lease; post-lock reclaims."""
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, worker_id="w-self", auto_recover_on_start=False)
            pub = bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r8-026-rec",
                )
            )
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    ("foreign", time.time() + 0.05, 9, pub["outbox_id"]),
                )
                conn.commit()

            ready = threading.Event()
            box: dict = {}

            def recover():
                ready.wait(timeout=2.0)
                box["r"] = bus.recover_inflight(only_expired=True)

            t1 = threading.Thread(target=_blocker, args=(db, 0.12, ready))
            t2 = threading.Thread(target=recover)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            with closing(sqlite3.connect(db)) as conn, conn:
                row = conn.execute(
                    "SELECT status, claimed_by FROM bus_outbox WHERE outbox_id=?",
                    (pub["outbox_id"],),
                ).fetchone()
            self.assertEqual(row[0], "pending", msg=box)
            self.assertIsNone(row[1])
            self.assertGreaterEqual(box["r"].get("requeued"), 1)

    def test_recover_does_not_steal_live_foreign_lease(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, worker_id="w-self", auto_recover_on_start=False)
            pub = bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r8-026-live",
                )
            )
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    ("foreign", time.time() + 60.0, 9, pub["outbox_id"]),
                )
                conn.commit()
            ready = threading.Event()
            box: dict = {}

            def recover():
                ready.wait(timeout=2.0)
                box["r"] = bus.recover_inflight(only_expired=True)

            t1 = threading.Thread(target=_blocker, args=(db, 0.08, ready))
            t2 = threading.Thread(target=recover)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            with closing(sqlite3.connect(db)) as conn, conn:
                row = conn.execute(
                    "SELECT status, claimed_by FROM bus_outbox WHERE outbox_id=?",
                    (pub["outbox_id"],),
                ).fetchone()
            self.assertEqual(row[0], "processing")
            self.assertEqual(row[1], "foreign")
            self.assertEqual(box["r"].get("requeued"), 0)

    def test_acquire_claim_uses_post_lock_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, worker_id="w2", auto_recover_on_start=False)
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    """
                    INSERT INTO bus_consumer_claims(
                        consumer_id, event_id, outbox_id, worker_id, fencing_token,
                        lease_expires_at, status, claimed_at, completed_at
                    ) VALUES(?,?,?,?,?,?, 'processing', ?, NULL)
                    """,
                    ("c1", "e-acq", None, "other", 1, time.time() + 0.05, time.time()),
                )
                conn.commit()

            ready = threading.Event()
            box: dict = {}

            def acquire():
                ready.wait(timeout=2.0)
                box["r"] = bus._acquire_consumer_claim(
                    consumer_id="c1",
                    event_id="e-acq",
                    outbox_id=None,
                    fencing_token=None,
                )

            t1 = threading.Thread(target=_blocker, args=(db, 0.12, ready))
            t2 = threading.Thread(target=acquire)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            # Post-lock now sees expiry → reclaim. Stale pre-lock would claim_held.
            self.assertTrue(box["r"].get("ok"), msg=box)
            self.assertEqual(box["r"].get("status"), "reclaimed")
            self.assertEqual(box["r"].get("fencing_token"), 2)


class Eda028PortOnlyOutcomesTests(unittest.TestCase):
    def test_fabricated_persisted_true_rejected(self):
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
                    # Fabricated success — not sealed by persistence port.
                    return {"ok": True, "persisted": True, "outcome_kind": "verified_write"}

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
                    idempotency_key="r8-028-fab",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
                ).fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertEqual(items, 0)
            statuses = [r.get("status") for r in (drained.get("results") or [])]
            self.assertTrue(any(s == "error" for s in statuses), msg=drained)

    def test_port_verified_write_finalizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            kinds: list[str] = []

            def handler(event):
                ctx = event["__delivery__"]

                def effect(port):
                    out = port.apply_projection(
                        "policy", event, effect_overlay=policy_observe_effect(event)
                    )
                    kinds.append(str(out.get("outcome_kind")))
                    return out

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
                    idempotency_key="r8-028-ok",
                )
            )
            drained = bus.drain_outbox()
            self.assertIn("verified_write", kinds)
            with closing(sqlite3.connect(db)) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 1)
            self.assertGreaterEqual(drained.get("delivered", 0), 1)

    def test_port_fail_and_noop_distinguished(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )

            def fail_handler(event):
                ctx = event["__delivery__"]
                return ctx.run_protected(lambda port: port.fail_outcome(status="business_failed"))

            bus.register_consumer(
                consumer_id="failc",
                handler=fail_handler,
                idempotency_key="reg-fail",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r8-028-fail",
                )
            )
            d1 = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertTrue(any(r.get("status") == "error" for r in (d1.get("results") or [])))

            bus2 = SqliteEventBus(
                Path(tmp) / "eda2.db",
                worker_id="w2",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )

            def noop_handler(event):
                ctx = event["__delivery__"]
                return ctx.run_protected(lambda port: port.noop_outcome(reason="filtered"))

            bus2.register_consumer(
                consumer_id="noopc",
                handler=noop_handler,
                idempotency_key="reg-noop",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
                allow_noop=True,  # EDA-031: intentional filter noop must opt in
            )
            bus2.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r8-028-noop",
                )
            )
            d2 = bus2.drain_outbox()
            with closing(sqlite3.connect(Path(tmp) / "eda2.db")) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 1)
            self.assertGreaterEqual(d2.get("delivered", 0), 1)


class Sec002CallerBoundDlqTests(unittest.TestCase):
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
                idempotency_key="r8-sec",
            )
        )
        self.bus.drain_outbox()
        return pub["event_id"]

    def test_impersonation_rejected(self):
        eid = self._to_dlq()
        with self.assertRaises(ValueError) as ctx:
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="approved_skip",
                reason="skip",
                authorized_by="round8_op",  # allowlisted but not authenticated_caller
                auth_source="hermetic_test",
            )
        self.assertIn("impersonation", str(ctx.exception))

    def test_revoked_operator_rejected(self):
        bus = SqliteEventBus(
            Path(self.tmp.name) / "rev.db",
            worker_id="w",
            auto_recover_on_start=False,
            max_attempts=1,
            base_backoff_seconds=0.001,
            policy_context=trusted(
                detail={
                    "authorized_operators": ["tester"],
                    "authenticated_caller": "tester",
                    "revoked_operators": ["tester"],
                }
            ),
        )
        bus.register_consumer(
            consumer_id="ord",
            handler=lambda e: (_ for _ in ()).throw(RuntimeError("boom")),
            idempotency_key="reg-ord",
        )
        pub = bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="t",
                subject="agg",
                idempotency_key="r8-sec-rev",
            )
        )
        bus.drain_outbox()
        with self.assertRaises(ValueError) as ctx:
            bus.resolve_dlq(
                event_id=pub["event_id"],
                resolution_type="approved_skip",
                reason="skip",
                authorized_by="tester",
                auth_source="hermetic_test",
            )
        self.assertIn("revoked", str(ctx.exception))

    def test_fabricated_and_unverified_compensation_rejected(self):
        eid = self._to_dlq()
        with self.assertRaises(ValueError):
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="compensated",
                reason="fixed",
                authorized_by="tester",
                auth_source="hermetic_test",
                compensation_evidence={"ticket": "INC-1", "verified": False},
            )
        with self.assertRaises(ValueError):
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="compensated",
                reason="fixed",
                authorized_by="tester",
                auth_source="hermetic_test",
                compensation_evidence="not-json-evidence",
            )
        evidence = self.verifier.issue(
            event_id=eid,
            operator="tester",
            outcome="compensated",
            ticket="INC-9",
        )
        out = self.bus.resolve_dlq(
            event_id=eid,
            resolution_type="compensated",
            reason="fixed",
            authorized_by="tester",
            auth_source="hermetic_test",
            compensation_evidence=evidence,
        )
        self.assertTrue(out.get("ok"))


class Arch005FaultInjectionOutsideProdPortTests(unittest.TestCase):
    def test_prod_port_has_no_inject_test_fault_in_source(self):
        src = inspect.getsource(SqliteEventBus._run_fenced_uow)
        # Production _Port body must not define inject_test_fault; adapter import OK.
        port_block = src.split("class _Port:")[1].split("with closing")[0]
        self.assertNotIn("def inject_test_fault", port_block)

    def test_fault_adapter_still_forces_uow_rollback(self):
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
                    port.inject_test_fault("expire_ownership")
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
                    idempotency_key="r8-arch",
                )
            )
            bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items WHERE name='policy'"
                ).fetchone()[0]
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(items, 0)
            self.assertEqual(receipts, 0)


class Qa001FailFirstCoverageTests(unittest.TestCase):
    def test_equal_fence_values_do_not_cross_update_consumer(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, worker_id="w", auto_recover_on_start=False)
            pub = bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r8-qa-fence",
                )
            )
            oid = int(pub["outbox_id"])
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
                    ("c1", pub["event_id"], oid, bus.worker_id, 5, time.time() + 30, time.time()),
                )
                conn.commit()
            before = None
            with closing(sqlite3.connect(db)) as conn, conn:
                before = conn.execute(
                    "SELECT lease_expires_at FROM bus_consumer_claims WHERE consumer_id='c1'"
                ).fetchone()[0]
            renewed = bus.renew_lease(oid, 5)
            self.assertTrue(renewed.get("renewed"))
            with closing(sqlite3.connect(db)) as conn, conn:
                after = conn.execute(
                    "SELECT lease_expires_at, fencing_token FROM bus_consumer_claims "
                    "WHERE consumer_id='c1'"
                ).fetchone()
            self.assertEqual(after[0], before)
            self.assertEqual(after[1], 5)

    def test_multi_consumer_independent_claims(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            for cid in ("c-a", "c-b"):
                bus.register_consumer(
                    consumer_id=cid,
                    handler=lambda e, _cid=cid: e["__delivery__"].run_protected(
                        lambda port: port.apply_projection(
                            "policy", e, effect_overlay=policy_observe_effect(e)
                        )
                    ),
                    idempotency_key=f"reg-{cid}",
                    mutates=True,
                    kind="simulation",
                    allowed_projections=("policy",),
                )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r8-qa-multi",
                )
            )
            bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                claims = conn.execute(
                    "SELECT consumer_id, fencing_token, status FROM bus_consumer_claims "
                    "ORDER BY consumer_id"
                ).fetchall()
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(len(claims), 2)
            self.assertEqual(receipts, 2)
            self.assertTrue(all(c[2] == "completed" for c in claims))

    def test_concurrent_renew_under_contention(self):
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
                    idempotency_key="r8-qa-renew",
                )
            )
            oid = int(pub["outbox_id"])
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                    "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                    (bus.worker_id, time.time() + 0.05, 4, oid),
                )
                conn.commit()
            ready = threading.Event()
            box: dict = {}

            def renew():
                ready.wait(timeout=2.0)
                box["r"] = bus.renew_lease(oid, 4)

            t1 = threading.Thread(target=_blocker, args=(db, 0.12, ready))
            t2 = threading.Thread(target=renew)
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertFalse(box["r"].get("renewed"), msg=box)
            self.assertEqual(box["r"].get("reason"), "lease_expired")


if __name__ == "__main__":
    unittest.main()
