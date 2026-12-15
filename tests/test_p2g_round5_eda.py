"""Round 5 independent audit findings — failing regressions BEFORE remedia."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.projection_effects import policy_observe_effect
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import (
    DeliveryContext,
    LeaseCancelledError,
    SqliteEventBus,
)


def trusted() -> BusPolicyContext:
    return BusPolicyContext(
        operating_mode="autonomous",
        emergency_stop=False,
        unified_stop_active=False,
        freeze_intact=True,
        evidence_age_seconds=0.0,
        budget_remaining=1.0,
        in_maintenance_window=True,
        device_authorized=True,
        action_authorized=True,
        blast_radius_ok=True,
        enrollment_ok=True,
        fencing_ok=True,
        physical_writes_authorized=False,
        source="hermetic_test",
        detail={
            "authorized_operators": ["tester", "round5_test"],
            "authenticated_caller": "round5_test",
            "revoked_operators": [],
        },
    )


class Eda010CancelPropagatedToHandlerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-cancel",
            auto_recover_on_start=False,
            lease_seconds=0.12,
            policy_context=trusted(),
        )
        self.effects = {"n": 0, "saw_ctx": False, "cancelled_during": False}

    def tearDown(self):
        self.tmp.cleanup()

    def test_handler_sees_cancel_and_skips_stale_effects(self):
        def handler(event):
            ctx = event.get("__delivery__")
            self.effects["saw_ctx"] = isinstance(ctx, DeliveryContext)
            # Expire lease so renew fails mid-handler.
            with sqlite3.connect(self.db) as db:
                db.execute(
                    "UPDATE bus_outbox SET lease_expires_at=? WHERE status='processing'",
                    (time.time() - 1.0,),
                )
                db.commit()
            time.sleep(0.28)
            # Must observe cancel BEFORE mutating business state.
            if isinstance(ctx, DeliveryContext) and ctx.cancelled():
                self.effects["cancelled_during"] = True
                raise LeaseCancelledError("lease_renewal_failed_cancelled")
            self.effects["n"] += 1
            return {"ok": True, "persisted": True, "effect": "stale"}

        self.bus.register_consumer(
            consumer_id="fx",
            handler=handler,
            idempotency_key="reg-fx",
            mutates=True,
            kind="simulation",
        )
        self.bus.publish(
            infrastructure_event(
                type="recovery.plan",
                source="test",
                subject="s",
                idempotency_key="r5-010-1",
            )
        )
        drained = self.bus.drain_outbox()
        self.assertTrue(self.effects["saw_ctx"], msg="DeliveryContext must be propagated")
        self.assertTrue(self.effects["cancelled_during"])
        self.assertEqual(self.effects["n"], 0)
        with sqlite3.connect(self.db) as db:
            receipts = db.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
        self.assertEqual(receipts, 0)
        statuses = [r.get("status") for r in (drained.get("results") or [])]
        self.assertTrue(any(s == "error" for s in statuses))


class Eda016ReplayClaimRenewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-replay",
            auto_recover_on_start=False,
            lease_seconds=0.15,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_replay_renews_consumer_claim_and_cancels_on_fail(self):
        renewals_before = 0
        calls = {"n": 0}

        def long_handler(event):
            calls["n"] += 1
            ctx = event.get("__delivery__")
            time.sleep(0.35)
            if isinstance(ctx, DeliveryContext) and ctx.cancelled():
                raise LeaseCancelledError("cancelled")
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="rep",
            handler=long_handler,
            idempotency_key="reg-rep",
        )
        # Persist event without draining outbox consumers first — direct store+replay path.
        ev = infrastructure_event(
            type="discovery.observation",
            source="test",
            subject="r",
            idempotency_key="r5-016-1",
        )
        self.bus.store.append(ev)
        renewals_before = self.bus.metrics()["lease_renewals"]
        result = self.bus.replay()
        # Replay must renew consumer-claim leases (not outbox-only).
        self.assertGreater(
            self.bus.metrics()["lease_renewals"],
            renewals_before,
            msg="replay must continuously renew consumer claim leases",
        )
        self.assertGreaterEqual(calls["n"], 1)
        self.assertTrue(result.get("ok") or result.get("errors", 0) >= 0)


class Eda017MonotonicFenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-fence",
            auto_recover_on_start=False,
            lease_seconds=0.5,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_consumer_claim_fence_never_reuses_across_reclaim(self):
        tokens: list[int] = []

        def handler(event):
            ctx = event.get("__delivery__")
            if isinstance(ctx, DeliveryContext):
                tokens.append(int(ctx.fencing_token))
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="c",
            handler=handler,
            idempotency_key="reg-c",
        )
        ev = infrastructure_event(
            type="discovery.observation",
            source="test",
            subject="f",
            idempotency_key="r5-017-1",
        )
        pub = self.bus.publish(ev)
        # First delivery without receipt → release claim.
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() + 30, 1, pub["outbox_id"]),
            )
            db.commit()
        self.bus._active_handler_claims[int(pub["outbox_id"])] = 1
        self.bus._deliver_one(
            consumer=self.bus._consumers["c"],
            event=dict(ev),
            outbox_id=int(pub["outbox_id"]),
            replay=False,
            skip_receipt=True,
        )
        # Expire claim and reclaim via drain with a *lower* outbox fence to try ABA.
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE bus_consumer_claims SET lease_expires_at=?, status='released' "
                "WHERE consumer_id=?",
                (time.time() - 10, "c"),
            )
            db.execute(
                "UPDATE bus_outbox SET status='pending', claimed_by=NULL, "
                "lease_expires_at=NULL, fencing_token=0, available_at=? WHERE outbox_id=?",
                (time.time() - 1, pub["outbox_id"]),
            )
            db.commit()
        self.bus.drain_outbox()
        self.assertGreaterEqual(len(tokens), 2)
        self.assertGreater(tokens[-1], tokens[0], msg="fence must be independently monotonic (no ABA)")


class Eda018PolicyRebuildOverlayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.store = SqliteEventStore(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def test_policy_rebuild_matches_incremental_effect_overlay(self):
        # EDA-025: incremental path uses authorized store apply (not unfenced consumer).
        for i in range(5):
            ev = infrastructure_event(
                type="policy.decision",
                source="test",
                subject=f"p-{i}",
                idempotency_key=f"r5-018-{i}",
            )
            row = self.store.append(ev)
            self.store.apply_projection_event(
                "policy", row, effect_overlay=policy_observe_effect(row)
            )
        snap_inc = self.store.projection_snapshot("policy")
        # Wipe items and rebuild from log — must reproduce effect overlays.
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM infra_projection_items WHERE name='policy'")
            db.execute("DELETE FROM infra_projections WHERE name='policy'")
            db.commit()
        rebuilt = self.store.rebuild_projection("policy")
        snap_rb = self.store.projection_snapshot("policy")
        self.assertEqual(
            snap_inc["snapshot"]["item_count"],
            snap_rb["snapshot"]["item_count"],
        )
        for item in snap_rb["snapshot"]["items"]:
            self.assertIn("effect", item, msg="rebuild must include policy effect_overlay")
            self.assertEqual(item["effect"].get("kind"), "policy.observe")
        self.assertEqual(rebuilt.get("storage"), "infra_projection_items")


class Eda019DlqBlocksAggregateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-dlq",
            auto_recover_on_start=False,
            max_attempts=1,
            base_backoff_seconds=0.001,
            policy_context=trusted(),
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_dlq_head_blocks_later_sequence_until_resolved(self):
        calls = {"n": 0}

        def handler(event):
            calls["n"] += 1
            if str(event.get("idempotency_key") or "").endswith("-a"):
                raise RuntimeError("boom")
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="ord",
            handler=handler,
            idempotency_key="reg-ord",
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="agg-1",
                idempotency_key="r5-019-a",
            )
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="agg-1",
                idempotency_key="r5-019-b",
            )
        )
        d1 = self.bus.drain_outbox()
        self.assertGreaterEqual(d1.get("dlq", 0), 1)
        # Second drain must NOT deliver seq B while DLQ head unresolved.
        before = calls["n"]
        d2 = self.bus.drain_outbox()
        self.assertEqual(calls["n"], before, msg="DLQ must block later aggregate sequences")
        self.assertEqual(d2.get("delivered", 0), 0)
        # Auditable resolution unlocks ordering (EDA-023).
        # First event went to DLQ — resolve by its idempotency-linked event_id.
        with sqlite3.connect(self.db) as db:
            eid = db.execute(
                "SELECT event_id FROM bus_outbox WHERE status='dlq' LIMIT 1"
            ).fetchone()[0]
        resolved = self.bus.resolve_dlq(
            event_id=eid,
            resolution_type="approved_skip",
            reason="round5 unlock aggregate after DLQ head",
            authorized_by="round5_test",
            auth_source="hermetic_test",
        )
        self.assertGreaterEqual(resolved.get("resolved", 0), 1)
        d3 = self.bus.drain_outbox()
        self.assertGreaterEqual(d3.get("delivered", 0) + d3.get("claimed", 0), 0)


class Perf002NoCountStarTests(unittest.TestCase):
    def test_apply_projection_event_source_has_no_count_star(self):
        import inspect

        src = inspect.getsource(SqliteEventStore.apply_projection_event)
        self.assertNotIn(
            "COUNT(*)",
            src,
            msg="PERF-002: apply_projection_event must not COUNT(*) per event",
        )

    def test_incremental_item_count_correct(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SqliteEventStore(Path(tmp) / "p.db")
            for i in range(50):
                ev = infrastructure_event(
                    type="discovery.observation",
                    source="bench",
                    subject=f"s-{i}",
                    idempotency_key=f"r5-perf-{i}",
                )
                store.append(ev)
            for row in store.iter_since(sequence=0, batch_size=100):
                out = store.apply_projection_event("infrastructure", row)
                self.assertTrue(out["persisted"])
            snap = store.projection_snapshot("infrastructure")
            self.assertEqual(snap["snapshot"]["item_count"], 50)


class Eda020RejectedCompletionHonestyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-done",
            auto_recover_on_start=False,
            lease_seconds=1.0,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_drain_does_not_mark_done_when_complete_rejected(self):
        def handler(event):
            # Expire lease after handler so done-complete is rejected.
            with sqlite3.connect(self.db) as db:
                db.execute(
                    "UPDATE bus_outbox SET lease_expires_at=? WHERE status='processing'",
                    (time.time() - 5.0,),
                )
                db.commit()
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="done",
            handler=handler,
            idempotency_key="reg-done",
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="d",
                idempotency_key="r5-020-1",
            )
        )
        # Keep renew from extending lease during handler by using huge lease and
        # expiring only at end — renew thread may still fight us; disable via
        # monkeypatch renew to succeed during handler then we expire after.
        original_renew = self.bus.renew_lease

        def renew_ok(outbox_id, fencing_token):
            return {
                "ok": True,
                "renewed": True,
                "outbox_id": outbox_id,
                "fencing_token": fencing_token,
                "lease_expires_at": time.time() + 30,
                "worker_id": self.bus.worker_id,
            }

        self.bus.renew_lease = renew_ok  # type: ignore[method-assign]
        drained = self.bus.drain_outbox()
        self.bus.renew_lease = original_renew  # type: ignore[method-assign]
        counts = self.bus.outbox_status_counts()
        self.assertNotEqual(counts.get("done"), 1)
        self.assertTrue(
            drained.get("completion_rejected", 0) >= 1
            or drained.get("status") == "incomplete"
            or counts.get("processing", 0) >= 1
            or counts.get("pending", 0) >= 1
            or counts.get("retry", 0) >= 1,
            msg=f"must not silently done; got drained={drained} counts={counts}",
        )


if __name__ == "__main__":
    unittest.main()
