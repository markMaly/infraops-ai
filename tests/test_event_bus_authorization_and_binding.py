"""Durable authorization and authoritative event projection binding."""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from resolver.domain.contracts.bus_policy import AuthIdentity, BusPolicyContext
from resolver.domain.contracts.compensation_evidence import HermeticCompensationVerifier
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.projection_effects import policy_observe_effect
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from tests.helpers.bus_policy_fixtures import trusted_policy


def trusted(**overrides):
    return trusted_policy(
        caller="tester", operators=["tester", "round12_op"], **overrides
    )


class Arch006DurableAndMidTxnAuthTests(unittest.TestCase):
    def _to_dlq(self, bus: SqliteEventBus, key: str) -> str:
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
                idempotency_key=key,
            )
        )
        bus.drain_outbox()
        return pub["event_id"]

    def test_request_id_reuse_across_workers_durable(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            policy = trusted()
            bus1 = SqliteEventBus(
                db,
                worker_id="w1",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=policy,
            )
            eid = self._to_dlq(bus1, "r12-arch-cross-w")
            out = bus1.resolve_dlq(
                event_id=eid,
                resolution_type="approved_skip",
                reason="once",
                authorized_by="tester",
                auth_source="hermetic_test",
            )
            self.assertTrue(out.get("ok"))
            # Second worker, same DB, force same request_id onto fresh policy.
            consumed = policy.auth_identity
            self.assertIsInstance(consumed, AuthIdentity)
            bus2 = SqliteEventBus(
                db,
                worker_id="w2",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
            )
            bus2.policy_context = replace(
                bus2.policy_context,
                auth_identity=consumed,
                policy_generation=consumed.policy_generation,
            )
            bus2._policy_generation = int(consumed.policy_generation)
            with self.assertRaises(ValueError) as ctx:
                bus2.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="reuse",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertIn("reused", str(ctx.exception))

    def test_request_id_reuse_after_process_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            policy = trusted(policy_generation=0)
            bus1 = SqliteEventBus(
                db,
                worker_id="w1",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=policy,
            )
            eid = self._to_dlq(bus1, "r12-arch-restart")
            ident = bus1.policy_context.auth_identity
            bus1.resolve_dlq(
                event_id=eid,
                resolution_type="approved_skip",
                reason="once",
                authorized_by="tester",
                auth_source="hermetic_test",
            )
            # Process restart: new bus, empty in-memory set, same durable DB.
            bus2 = SqliteEventBus(
                db,
                worker_id="w2",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(policy_generation=0),
            )
            bus2.policy_context = replace(
                bus2.policy_context,
                auth_identity=ident,
                policy_generation=0,
            )
            bus2._policy_generation = 0
            with self.assertRaises(ValueError) as ctx:
                bus2.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="after_restart",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertIn("reused", str(ctx.exception))

    def test_concurrent_policy_updates_advance_generation_without_lost_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            buses = [
                SqliteEventBus(
                    db,
                    worker_id=f"worker-{index}",
                    auto_recover_on_start=False,
                    policy_context=trusted(),
                )
                for index in range(2)
            ]
            initial_generation = buses[0]._policy_generation
            barrier = threading.Barrier(2)

            def update(bus):
                barrier.wait(timeout=5)
                bus.set_policy_context(trusted(emergency_stop=True))
                return bus._policy_generation

            with ThreadPoolExecutor(max_workers=2) as pool:
                generations = list(pool.map(update, buses))

            with closing(sqlite3.connect(db)) as conn:
                durable_generation = int(
                    conn.execute(
                        "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
                    ).fetchone()[0]
                )
            self.assertEqual(durable_generation, initial_generation + 2)
            self.assertEqual(sorted(generations), [initial_generation + 1, initial_generation + 2])

    def test_estop_after_auth_before_write_aborts(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
                allow_test_faults=True,
            )
            eid = self._to_dlq(bus, "r12-arch-estop")

            def hold(db=None):
                from dataclasses import replace

                bus.policy_context = replace(
                    bus.policy_context, emergency_stop=True
                )

            bus._dlq_resolve_pre_write_hook = hold
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="mid",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertTrue(
                "stop" in str(ctx.exception) or "denied" in str(ctx.exception),
                msg=str(ctx.exception),
            )
            with closing(sqlite3.connect(db)) as conn:
                resolved = conn.execute(
                    "SELECT COUNT(*) FROM bus_outbox WHERE status='dlq_resolved'"
                ).fetchone()[0]
                still_dlq = conn.execute(
                    "SELECT COUNT(*) FROM bus_outbox WHERE status='dlq'"
                ).fetchone()[0]
            self.assertEqual(resolved, 0)
            self.assertEqual(still_dlq, 1)

    def test_revoke_after_auth_before_write_aborts(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
                allow_test_faults=True,
            )
            eid = self._to_dlq(bus, "r12-arch-revoke")

            def hold(db=None):
                from dataclasses import replace

                bus.policy_context = replace(
                    bus.policy_context,
                    detail={
                        "authorized_operators": ["tester"],
                        "authenticated_caller": "tester",
                        "revoked_operators": ["tester"],
                    },
                )

            bus._dlq_resolve_pre_write_hook = hold
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="mid_revoke",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            msg = str(ctx.exception)
            self.assertTrue(
                "revoked" in msg or "policy_changed" in msg or "stale" in msg,
                msg=msg,
            )
            with closing(sqlite3.connect(db)) as conn:
                resolved = conn.execute(
                    "SELECT COUNT(*) FROM bus_outbox WHERE status='dlq_resolved'"
                ).fetchone()[0]
            self.assertEqual(resolved, 0)

    def test_policy_gen_change_after_auth_before_write_aborts(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
                allow_test_faults=True,
            )
            eid = self._to_dlq(bus, "r12-arch-gen")

            def hold(db=None):
                import time

                row = db.execute(
                    "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
                ).fetchone()
                current = int(row[0] or 0) if row else 0
                db.execute(
                    """
                    UPDATE bus_runtime_policy
                    SET value=?, updated_at=?
                    WHERE key='policy_generation'
                    """,
                    (str(current + 1), time.time()),
                )
                bus._policy_generation = current + 1

            bus._dlq_resolve_pre_write_hook = hold
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="mid_gen",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            msg = str(ctx.exception)
            self.assertTrue(
                "policy_changed" in msg or "stale" in msg or "generation" in msg,
                msg=msg,
            )
            with closing(sqlite3.connect(db)) as conn:
                resolved = conn.execute(
                    "SELECT COUNT(*) FROM bus_outbox WHERE status='dlq_resolved'"
                ).fetchone()[0]
            self.assertEqual(resolved, 0)

    def test_policy_context_update_fails_closed_when_durable_generation_is_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            prior_generation = bus._policy_generation
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "DELETE FROM bus_runtime_policy WHERE key='policy_generation'"
                )

            with self.assertRaisesRegex(RuntimeError, "policy_generation_missing"):
                bus.set_policy_context(trusted(emergency_stop=True))

            self.assertEqual(bus._policy_generation, prior_generation)
            self.assertFalse(bus.policy_context.emergency_stop)
            with closing(sqlite3.connect(db)) as conn:
                row = conn.execute(
                    "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
                ).fetchone()
            self.assertIsNone(row)

    def test_policy_context_update_rejects_malformed_durable_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            prior_generation = bus._policy_generation
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "UPDATE bus_runtime_policy SET value='' WHERE key='policy_generation'"
                )

            with self.assertRaisesRegex(RuntimeError, "policy_generation_invalid"):
                bus.set_policy_context(trusted(emergency_stop=True))

            self.assertEqual(bus._policy_generation, prior_generation)
            self.assertFalse(bus.policy_context.emergency_stop)
            with closing(sqlite3.connect(db)) as conn:
                value = conn.execute(
                    "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
                ).fetchone()[0]
            self.assertEqual(value, "")

    def test_restart_does_not_reinitialize_missing_policy_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            SqliteEventBus(
                db,
                worker_id="first",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute(
                    "DELETE FROM bus_runtime_policy WHERE key='policy_generation'"
                )

            with self.assertRaisesRegex(RuntimeError, "policy_generation_missing"):
                SqliteEventBus(
                    db,
                    worker_id="after-restart",
                    auto_recover_on_start=False,
                    policy_context=trusted(),
                )

            with closing(sqlite3.connect(db)) as conn:
                row = conn.execute(
                    "SELECT value FROM bus_runtime_policy WHERE key='policy_generation'"
                ).fetchone()
            self.assertIsNone(row)


class Eda030AuthoritativeContentAndProjectionAllowlistTests(unittest.TestCase):
    def test_same_id_mutated_subject_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                hijacked = dict(event)
                hijacked["subject"] = "HIJACKED-SUBJECT"

                def effect(port):
                    return port.apply_projection(
                        "policy",
                        hijacked,
                        effect_overlay=policy_observe_effect(hijacked),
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
                    subject="real-subject",
                    idempotency_key="r12-030-hijack",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items"
                ).fetchone()[0]
                hijacked = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items WHERE body LIKE ?",
                    ("%HIJACKED-SUBJECT%",),
                ).fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertEqual(items, 0)
            self.assertEqual(hijacked, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or [])),
                msg=f"expected content bind reject, got {drained}",
            )

    def test_disallowed_known_projection_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                # Policy consumer tries to write execution projection.
                return ctx.run_protected(
                    lambda port: port.apply_projection(
                        "execution", event, effect_overlay=policy_observe_effect(event)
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
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r12-030-exec",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                exec_items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items WHERE name='execution'"
                ).fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertEqual(exec_items, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or [])),
                msg=f"expected projection allowlist reject, got {drained}",
            )

    def test_permitted_projection_with_bound_content_ok(self):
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
                    idempotency_key="r12-030-ok",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items WHERE event_id=?",
                    (pub["event_id"],),
                ).fetchone()[0]
            self.assertEqual(receipts, 1)
            self.assertEqual(items, 1)
            self.assertGreaterEqual(drained.get("delivered", 0), 1)


class Sec002HermeticNotActualProofTests(unittest.TestCase):
    def test_default_hermetic_verifier_denied_for_compensated(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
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
                    idempotency_key="r12-sec-herm",
                )
            )
            bus.drain_outbox()
            hermetic = HermeticCompensationVerifier()
            bus.set_compensation_verifier(hermetic)
            evidence = hermetic.issue(
                event_id=pub["event_id"],
                operator="tester",
                outcome="compensated",
                ticket="INC-R12",
            )
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=pub["event_id"],
                    resolution_type="compensated",
                    reason="not_actual",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                    compensation_evidence=evidence,
                )
            msg = str(ctx.exception)
            self.assertTrue(
                "hermetic" in msg or "actual" in msg or "proof" in msg or "unavailable" in msg,
                msg=msg,
            )

    def test_compensated_without_verifier_still_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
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
                    idempotency_key="r12-sec-none",
                )
            )
            bus.drain_outbox()
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=pub["event_id"],
                    resolution_type="compensated",
                    reason="no_verifier",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                    compensation_evidence={"ticket": "X", "verified": True},
                )
            self.assertIn("verifier_unavailable", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
