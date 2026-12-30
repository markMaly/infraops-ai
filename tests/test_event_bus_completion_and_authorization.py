"""Event-bus completion evidence, compensation and authorization regressions."""
from __future__ import annotations

from contextlib import closing
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver.domain.contracts.compensation_evidence import HermeticCompensationVerifier
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.persistence_outcome import seal_persistence_outcome
from resolver.domain.contracts.projection_effects import policy_observe_effect
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from tests.helpers.bus_policy_fixtures import trusted_policy


def trusted(**overrides):
    return trusted_policy(
        caller="tester", operators=["tester", "round9_op"], **overrides
    )


class Eda028UowBoundEvidenceTests(unittest.TestCase):
    def test_public_seal_mint_cannot_finalize(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]

                def effect(port):
                    # Public mint must not be finalize-capable (EDA-028).
                    return seal_persistence_outcome(
                        "verified_write",
                        detail={"persisted": True, "name": "policy"},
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
                    idempotency_key="r9-028-public",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or []))
            )

    def test_reused_unrelated_evidence_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )
            stolen: dict = {}

            def handler_a(event):
                ctx = event["__delivery__"]

                def effect(port):
                    out = port.apply_projection(
                        "policy", event, effect_overlay=policy_observe_effect(event)
                    )
                    stolen["evidence"] = dict(out)
                    return out

                return ctx.run_protected(effect)

            bus.register_consumer(
                consumer_id="a",
                handler=handler_a,
                idempotency_key="reg-a",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r9-028-a",
                )
            )
            bus.drain_outbox()
            self.assertTrue(stolen.get("evidence"))

            def handler_b(event):
                ctx = event["__delivery__"]

                def effect(port):
                    # Reuse unrelated prior evidence — must reject.
                    return stolen["evidence"]

                return ctx.run_protected(effect)

            bus.register_consumer(
                consumer_id="b",
                handler=handler_b,
                idempotency_key="reg-b",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s2",
                    idempotency_key="r9-028-b",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                b_receipts = conn.execute(
                    "SELECT COUNT(*) FROM bus_receipts WHERE consumer_id='b'"
                ).fetchone()[0]
            self.assertEqual(b_receipts, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or []))
            )

    def test_authorized_noop_explicit(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                return ctx.run_protected(
                    lambda port: port.noop_outcome(reason="filtered_by_policy")
                )

            bus.register_consumer(
                consumer_id="pol",
                handler=handler,
                idempotency_key="reg-pol",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
                allow_noop=True,  # EDA-031: intentional filter noop must opt in
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r9-028-noop",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 1)
            self.assertGreaterEqual(drained.get("delivered", 0), 1)


class Eda029DurableCompletionTests(unittest.TestCase):
    def test_fabricated_uow_finalized_rejected_without_db_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                # Fabricate success without run_protected / durable writes.
                return {
                    "ok": True,
                    "persisted": True,
                    "uow_finalized": True,
                    "status": "delivered",
                }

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
                    idempotency_key="r9-029-fab",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                claims = conn.execute(
                    "SELECT status FROM bus_consumer_claims WHERE event_id=?",
                    (pub["event_id"],),
                ).fetchall()
                outbox = conn.execute(
                    "SELECT status FROM bus_outbox WHERE event_id=?",
                    (pub["event_id"],),
                ).fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertTrue(all(c[0] != "completed" for c in claims))
            self.assertNotEqual(outbox, "done")
            statuses = [r.get("status") for r in (drained.get("results") or [])]
            self.assertTrue(any(s == "error" for s in statuses), msg=drained)

    def test_real_uow_verifies_durable_receipt_and_checkpoint(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                return ctx.run_protected(
                    lambda port: port.apply_projection(
                        "policy", event, effect_overlay=policy_observe_effect(event)
                    )
                )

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
                    idempotency_key="r9-029-ok",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn, conn:
                receipt = conn.execute(
                    "SELECT 1 FROM bus_receipts WHERE consumer_id='pol' AND event_id=?",
                    (pub["event_id"],),
                ).fetchone()
                claim = conn.execute(
                    "SELECT status, fencing_token FROM bus_consumer_claims "
                    "WHERE consumer_id='pol' AND event_id=?",
                    (pub["event_id"],),
                ).fetchone()
                cp = conn.execute(
                    "SELECT last_sequence FROM bus_checkpoints WHERE consumer_id='pol'"
                ).fetchone()
            self.assertIsNotNone(receipt)
            self.assertEqual(claim[0], "completed")
            self.assertGreaterEqual(int(cp[0] or 0), int(pub.get("sequence") or 0))
            self.assertGreaterEqual(drained.get("delivered", 0), 1)


class Sec002VerifierBoundCompensationTests(unittest.TestCase):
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
        self.verifier = HermeticCompensationVerifier(max_age_seconds=60.0, accept_as_actual_proof=True)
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
                idempotency_key="r9-sec",
            )
        )
        self.bus.drain_outbox()
        return pub["event_id"]

    def test_verifier_unavailable_denied(self):
        eid = self._to_dlq()
        self.bus.set_compensation_verifier(None)
        with self.assertRaises(ValueError) as ctx:
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="compensated",
                reason="fixed",
                authorized_by="tester",
                auth_source="hermetic_test",
                compensation_evidence={"ticket": "X", "verified": True},
            )
        self.assertIn("verifier_unavailable", str(ctx.exception))

    def test_fabricated_stale_unrelated_rejected(self):
        eid = self._to_dlq()
        with self.assertRaises(ValueError):
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="compensated",
                reason="fixed",
                authorized_by="tester",
                auth_source="hermetic_test",
                compensation_evidence={
                    "ticket": "INC-1",
                    "verified": True,
                    "token": "forged",
                    "event_id": eid,
                    "operator": "tester",
                    "outcome": "compensated",
                    "verifier_id": "hermetic",
                    "issued_at": time.time(),
                },
            )
        # Unrelated event binding
        other = self.verifier.issue(
            event_id="other-event",
            operator="tester",
            outcome="compensated",
            ticket="INC-2",
        )
        with self.assertRaises(ValueError) as ctx:
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="compensated",
                reason="fixed",
                authorized_by="tester",
                auth_source="hermetic_test",
                compensation_evidence=other,
            )
        self.assertIn("unrelated", str(ctx.exception))
        # Stale
        stale_v = HermeticCompensationVerifier(max_age_seconds=0.01, accept_as_actual_proof=True)
        self.bus.set_compensation_verifier(stale_v)
        evidence = stale_v.issue(
            event_id=eid, operator="tester", outcome="compensated", ticket="INC-3"
        )
        time.sleep(0.02)
        with self.assertRaises(ValueError) as ctx:
            self.bus.resolve_dlq(
                event_id=eid,
                resolution_type="compensated",
                reason="fixed",
                authorized_by="tester",
                auth_source="hermetic_test",
                compensation_evidence=evidence,
            )
        self.assertIn("stale", str(ctx.exception))


class Arch006RequestScopedAuthTests(unittest.TestCase):
    def test_cross_request_identity_reuse_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            policy = trusted()
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                allow_test_faults=True,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=policy,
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
                    idempotency_key="r9-arch-1",
                )
            )
            bus.drain_outbox()
            out = bus.resolve_dlq(
                event_id=pub["event_id"],
                resolution_type="approved_skip",
                reason="once",
                authorized_by="tester",
                auth_source="hermetic_test",
            )
            self.assertTrue(out.get("ok"))
            # Same request identity cannot be reused.
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=pub["event_id"],
                    resolution_type="approved_skip",
                    reason="again",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertIn("reused", str(ctx.exception))

    def test_policy_change_and_revoked_operator(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                allow_test_faults=True,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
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
                    idempotency_key="r9-arch-2",
                )
            )
            bus.drain_outbox()
            # Stale identity after policy change
            stale = bus.policy_context.auth_identity
            bus.set_policy_context(
                trusted(
                    detail={
                        "authorized_operators": ["tester"],
                        "authenticated_caller": "tester",
                        "revoked_operators": [],
                    }
                )
            )
            # Force-install stale identity onto current policy generation mismatch.
            from dataclasses import replace

            bus.policy_context = replace(
                bus.policy_context, auth_identity=stale
            )
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=pub["event_id"],
                    resolution_type="approved_skip",
                    reason="stale",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertTrue(
                "stale" in str(ctx.exception) or "policy_changed" in str(ctx.exception)
            )
            # Revoked after policy refresh
            bus.set_policy_context(
                trusted(
                    detail={
                        "authorized_operators": ["tester"],
                        "authenticated_caller": "tester",
                        "revoked_operators": ["tester"],
                    }
                )
            )
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=pub["event_id"],
                    resolution_type="approved_skip",
                    reason="revoked",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertIn("revoked", str(ctx.exception))


class RegressionEmptyReplayAndFencesTests(unittest.TestCase):
    def test_empty_replay_still_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(db, auto_recover_on_start=False)
            bus.register_consumer(
                consumer_id="c",
                handler=lambda e: {"ok": True, "persisted": True},
                idempotency_key="reg-c",
            )
            result = bus.replay(consumer_ids=[])
            self.assertFalse(result.get("ok"))
            self.assertEqual(result.get("status"), "no_replay_consumers")


if __name__ == "__main__":
    unittest.main()
