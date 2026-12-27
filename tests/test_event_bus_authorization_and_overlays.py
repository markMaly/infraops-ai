"""Authorization at commit and event projection overlay integrity."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from resolver.domain.contracts.compensation_evidence import HermeticCompensationVerifier
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.projection_effects import (
    execution_project_effect,
    policy_observe_effect,
)
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from tests.helpers.bus_policy_fixtures import trusted_policy


def trusted(**overrides):
    return trusted_policy(
        caller="tester", operators=["tester", "round13_op"], **overrides
    )


class Arch006CommitLinearizationTests(unittest.TestCase):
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

    def test_estop_after_consume_before_commit_aborts(self):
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
            eid = self._to_dlq(bus, "r13-arch-post-consume")

            def hold_pre_commit(db=None):
                # Same-process E-Stop after consume — no nested write txn.
                from dataclasses import replace

                bus.policy_context = replace(
                    bus.policy_context, emergency_stop=True
                )

            bus._dlq_resolve_pre_commit_hook = hold_pre_commit
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="post_consume_estop",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertTrue(
                "stop" in str(ctx.exception) or "denied" in str(ctx.exception)
                or "policy_changed" in str(ctx.exception),
                msg=str(ctx.exception),
            )
            with closing(sqlite3.connect(db)) as conn:
                resolved = conn.execute(
                    "SELECT COUNT(*) FROM bus_outbox WHERE status='dlq_resolved'"
                ).fetchone()[0]
                still_dlq = conn.execute(
                    "SELECT COUNT(*) FROM bus_outbox WHERE status='dlq'"
                ).fetchone()[0]
                resolutions = conn.execute(
                    "SELECT COUNT(*) FROM bus_dlq_resolutions"
                ).fetchone()[0]
            self.assertEqual(resolved, 0)
            self.assertEqual(still_dlq, 1)
            self.assertEqual(resolutions, 0)

    def test_policy_gen_durable_across_workers(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus1 = SqliteEventBus(
                db,
                worker_id="w1",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
                allow_test_faults=True,
            )
            eid = self._to_dlq(bus1, "r13-arch-gen-cross")
            # Worker 2 shares DB; worker 1 bumps durable policy generation mid-flight.
            bus2 = SqliteEventBus(
                db,
                worker_id="w2",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
                allow_test_faults=True,
            )

            def hold(db=None):
                # Simulate concurrent worker bumping durable policy_generation
                # on the shared DB using this write connection.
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

            bus2._dlq_resolve_pre_commit_hook = hold
            with self.assertRaises(ValueError) as ctx:
                bus2.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="cross_worker_gen",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertTrue(
                "policy_changed" in str(ctx.exception) or "generation" in str(ctx.exception),
                msg=str(ctx.exception),
            )
            with closing(sqlite3.connect(db)) as conn:
                resolved = conn.execute(
                    "SELECT COUNT(*) FROM bus_outbox WHERE status='dlq_resolved'"
                ).fetchone()[0]
            self.assertEqual(resolved, 0)


class Eda032OverlayIntegrityTests(unittest.TestCase):
    def test_unauthorized_overlay_fields_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                bad = dict(policy_observe_effect(event))
                bad["physical_writes_requested"] = True
                bad["hijack"] = "unauthorized"

                def effect(port):
                    return port.apply_projection("policy", event, effect_overlay=bad)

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
                    idempotency_key="r13-032-bad",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items"
                ).fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertEqual(items, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or [])),
                msg=f"expected overlay reject, got {drained}",
            )

    def test_overlay_cannot_force_filter_bypass_on_infrastructure(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                # discovery event into infrastructure is OK; force overlay is not permitted.
                return ctx.run_protected(
                    lambda port: port.apply_projection(
                        "infrastructure",
                        event,
                        effect_overlay={"kind": "forced", "bypass": True},
                    )
                )

            bus.register_consumer(
                consumer_id="infra",
                handler=handler,
                idempotency_key="reg-infra",
                mutates=True,
                kind="simulation",
                allowed_projections=("infrastructure",),
            )
            bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="t",
                    subject="s",
                    idempotency_key="r13-032-bypass",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or [])),
                msg=f"expected overlay-not-permitted, got {drained}",
            )

    def test_authorized_overlay_incremental_matches_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                return ctx.run_protected(
                    lambda port: port.apply_projection(
                        "policy",
                        event,
                        effect_overlay=policy_observe_effect(event),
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
                    idempotency_key="r13-032-eq",
                )
            )
            drained = bus.drain_outbox()
            self.assertGreaterEqual(drained.get("delivered", 0), 1)
            with closing(sqlite3.connect(db)) as conn:
                inc = conn.execute(
                    "SELECT body FROM infra_projection_items WHERE event_id=?",
                    (pub["event_id"],),
                ).fetchone()[0]
            store = SqliteEventStore(db)
            rebuilt = store.rebuild_projection("policy")
            self.assertTrue(rebuilt.get("ok", True) or rebuilt.get("count", 0) >= 1)
            with closing(sqlite3.connect(db)) as conn:
                reb = conn.execute(
                    "SELECT body FROM infra_projection_items WHERE event_id=?",
                    (pub["event_id"],),
                ).fetchone()[0]
            inc_obj = json.loads(inc)
            reb_obj = json.loads(reb)
            self.assertEqual(inc_obj.get("effect"), reb_obj.get("effect"))
            self.assertEqual(inc_obj.get("effect"), policy_observe_effect(json.loads(inc)))


class Sec002ProdHardGateTests(unittest.TestCase):
    def test_accept_as_actual_proof_ignored_without_test_faults(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(),
                allow_test_faults=False,  # production-like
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
                    idempotency_key="r13-sec-gate",
                )
            )
            bus.drain_outbox()
            hermetic = HermeticCompensationVerifier(accept_as_actual_proof=True)
            bus.set_compensation_verifier(hermetic)
            evidence = hermetic.issue(
                event_id=pub["event_id"],
                operator="tester",
                outcome="compensated",
                ticket="INC-R13",
            )
            with self.assertRaises(ValueError) as ctx:
                bus.resolve_dlq(
                    event_id=pub["event_id"],
                    resolution_type="compensated",
                    reason="prod_gate",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                    compensation_evidence=evidence,
                )
            msg = str(ctx.exception)
            self.assertTrue(
                "hermetic" in msg or "forbidden" in msg or "unavailable" in msg or "test" in msg,
                msg=msg,
            )


if __name__ == "__main__":
    unittest.main()
