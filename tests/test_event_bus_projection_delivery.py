"""Event delivery binding, protected outcomes and concurrent authorization."""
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

from resolver.bootstrap.phase2_wiring import bootstrap_production_event_bus
from resolver.domain.contracts.bus_policy import AuthIdentity, BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.projection_effects import policy_observe_effect
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from tests.helpers.bus_policy_fixtures import trusted_policy


def trusted(**overrides):
    return trusted_policy(
        caller="tester", operators=["tester", "round11_op"], **overrides
    )


class Eda030EventConsumerProjectionBindingTests(unittest.TestCase):
    """EDA-030: apply_projection must bind the UoW event (and consumer fence)."""

    def test_mismatched_event_id_cannot_finalize_projection(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                foreign = dict(event)
                foreign["event_id"] = "evt-foreign-not-in-uow"
                foreign["idempotency_key"] = "foreign-key"

                def effect(port):
                    # Handler tries to project a different event than the claim.
                    return port.apply_projection(
                        "policy",
                        foreign,
                        effect_overlay=policy_observe_effect(foreign),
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
                    idempotency_key="r11-030-mismatch",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
                foreign_items = conn.execute(
                    "SELECT COUNT(*) FROM infra_projection_items WHERE event_id=?",
                    ("evt-foreign-not-in-uow",),
                ).fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertEqual(foreign_items, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or [])),
                msg=f"expected binding reject, got {drained}",
            )

    def test_bound_event_still_projects(self):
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
                    idempotency_key="r11-030-ok",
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


class Eda031NoopCannotReplaceMandatoryOpsTests(unittest.TestCase):
    """EDA-031: bare noop must not replace mandatory projection effects."""

    def test_mutates_simulation_noop_without_opt_in_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                return ctx.run_protected(
                    lambda port: port.noop_outcome(reason="skipped_mandatory_projection")
                )

            bus.register_consumer(
                consumer_id="pol",
                handler=handler,
                idempotency_key="reg-pol",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
                # no allow_noop — mandatory projection path
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r11-031-noop",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or [])),
                msg=f"expected noop reject for mandatory ops, got {drained}",
            )

    def test_allow_noop_opt_in_still_finalizes(self):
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
                allow_noop=True,
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r11-031-allow",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 1)
            self.assertGreaterEqual(drained.get("delivered", 0), 1)

    def test_require_durable_ack_rejects_noop(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus = SqliteEventBus(
                db, worker_id="w", auto_recover_on_start=False, policy_context=trusted()
            )

            def handler(event):
                ctx = event["__delivery__"]
                return ctx.run_protected(
                    lambda port: port.noop_outcome(reason="ack_bypass")
                )

            bus.register_consumer(
                consumer_id="pol",
                handler=handler,
                idempotency_key="reg-pol",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
                require_durable_ack=True,
                allow_noop=True,  # opt-in cannot override durable-ack mandate
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r11-031-durable",
                )
            )
            drained = bus.drain_outbox()
            with closing(sqlite3.connect(db)) as conn:
                receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
            self.assertEqual(receipts, 0)
            self.assertTrue(
                any(r.get("status") == "error" for r in (drained.get("results") or [])),
                msg=f"expected durable-ack noop reject, got {drained}",
            )


class Arch006ConcurrentAuthPolicyRestartTests(unittest.TestCase):
    """ARCH-006: concurrent auth consume, revoke mid-flight, restart identity."""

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

    def test_concurrent_same_auth_identity_only_one_succeeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            policy = trusted()
            bus = SqliteEventBus(
                db,
                worker_id="w",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=policy,
            )
            eid = self._to_dlq(bus, "r11-arch-conc")
            barrier = threading.Barrier(2)
            results: list[object] = []

            def attempt():
                barrier.wait(timeout=5)
                try:
                    out = bus.resolve_dlq(
                        event_id=eid,
                        resolution_type="approved_skip",
                        reason="concurrent",
                        authorized_by="tester",
                        auth_source="hermetic_test",
                    )
                    results.append(out)
                except Exception as exc:  # noqa: BLE001 — capture race outcomes
                    results.append(exc)

            with ThreadPoolExecutor(max_workers=2) as pool:
                futs = [pool.submit(attempt) for _ in range(2)]
                for f in futs:
                    f.result(timeout=10)

            oks = [r for r in results if isinstance(r, dict) and r.get("ok")]
            errs = [r for r in results if isinstance(r, Exception)]
            self.assertEqual(len(oks), 1, msg=f"expected one success, got {results}")
            self.assertEqual(len(errs), 1, msg=f"expected one reuse reject, got {results}")
            self.assertIn("reused", str(errs[0]))

    def test_revoke_mid_flight_denies_resolve(self):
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
            eid = self._to_dlq(bus, "r11-arch-revoke")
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
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="revoked_mid",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            self.assertIn("revoked", str(ctx.exception))

    def test_restart_rejects_stale_identity_from_prior_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            bus1 = SqliteEventBus(
                db,
                worker_id="w1",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(policy_generation=0),
            )
            eid = self._to_dlq(bus1, "r11-arch-restart")
            stale = bus1.policy_context.auth_identity
            self.assertIsInstance(stale, AuthIdentity)

            # Process restart: new bus instance, policy refreshed (generation bump).
            bus2 = SqliteEventBus(
                db,
                worker_id="w2",
                auto_recover_on_start=False,
                max_attempts=1,
                base_backoff_seconds=0.001,
                policy_context=trusted(policy_generation=1),
            )
            # Attacker re-attaches pre-restart identity onto new policy.
            bus2.policy_context = replace(bus2.policy_context, auth_identity=stale)
            with self.assertRaises(ValueError) as ctx:
                bus2.resolve_dlq(
                    event_id=eid,
                    resolution_type="approved_skip",
                    reason="stale_after_restart",
                    authorized_by="tester",
                    auth_source="hermetic_test",
                )
            msg = str(ctx.exception)
            self.assertTrue(
                "stale" in msg or "policy_changed" in msg,
                msg=f"expected stale/policy_changed, got {msg}",
            )


class Qa002ProdModeNotHermeticTests(unittest.TestCase):
    """QA-002: prod budget/fence/E-Stop/fail-closed must not equal hermetic trusted."""

    def test_fail_closed_default_denies_mutating_unlike_hermetic(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "eda.db"
            hermetic = SqliteEventBus(
                db,
                worker_id="w-h",
                auto_recover_on_start=False,
                policy_context=trusted(),
            )
            effects = {"hermetic": 0, "prod": 0}

            def make_handler(key: str):
                def handler(event):
                    effects[key] += 1
                    ctx = event["__delivery__"]
                    return ctx.run_protected(
                        lambda port: port.apply_projection(
                            "policy", event, effect_overlay=policy_observe_effect(event)
                        )
                    )

                return handler

            hermetic.register_consumer(
                consumer_id="mut",
                handler=make_handler("hermetic"),
                idempotency_key="reg-mut",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            hermetic.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r11-qa-herm",
                )
            )
            h_drain = hermetic.drain_outbox()
            self.assertGreaterEqual(effects["hermetic"], 1)
            self.assertGreaterEqual(h_drain.get("delivered", 0), 1)

            prod = SqliteEventBus(
                Path(tmp) / "prod.db",
                worker_id="w-p",
                auto_recover_on_start=False,
                policy_context=BusPolicyContext.fail_closed_default(),
            )
            prod.register_consumer(
                consumer_id="mut",
                handler=make_handler("prod"),
                idempotency_key="reg-mut",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            prod.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r11-qa-prod",
                )
            )
            p_drain = prod.drain_outbox()
            self.assertEqual(effects["prod"], 0)
            statuses = [r.get("status") for r in (p_drain.get("results") or [])]
            self.assertTrue(
                any(s in {"error", "policy_denied"} for s in statuses)
                or p_drain.get("retried", 0) >= 1
                or p_drain.get("dlq", 0) >= 1,
                msg=f"expected fail-closed deny, got {p_drain}",
            )

    def test_prod_budget_zero_and_estop_and_fence_deny(self):
        cases = [
            {"budget_remaining": 0.0},
            {"emergency_stop": True},
            {"fencing_ok": False},
        ]
        for i, overrides in enumerate(cases):
            with self.subTest(**overrides):
                with tempfile.TemporaryDirectory() as tmp:
                    db = Path(tmp) / "eda.db"
                    bus = SqliteEventBus(
                        db,
                        worker_id="w",
                        auto_recover_on_start=False,
                        policy_context=trusted(**overrides),
                    )
                    effects = {"n": 0}

                    def handler(event):
                        effects["n"] += 1
                        ctx = event["__delivery__"]
                        return ctx.run_protected(
                            lambda port: port.apply_projection(
                                "policy",
                                event,
                                effect_overlay=policy_observe_effect(event),
                            )
                        )

                    bus.register_consumer(
                        consumer_id="mut",
                        handler=handler,
                        idempotency_key="reg-mut",
                        mutates=True,
                        kind="simulation",
                        allowed_projections=("policy",),
                    )
                    bus.publish(
                        infrastructure_event(
                            type="policy.decision",
                            source="t",
                            subject="s",
                            idempotency_key=f"r11-qa-gate-{i}",
                        )
                    )
                    drained = bus.drain_outbox()
                    self.assertEqual(effects["n"], 0)
                    statuses = [r.get("status") for r in (drained.get("results") or [])]
                    self.assertTrue(
                        any(s in {"error", "policy_denied"} for s in statuses)
                        or drained.get("retried", 0) >= 1
                        or drained.get("dlq", 0) >= 1,
                        msg=f"expected gate deny for {overrides}, got {drained}",
                    )

    def test_bootstrap_from_empty_environ_is_fail_closed_not_hermetic(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "prod.db"
            stacked = bootstrap_production_event_bus(
                database=db,
                environ={},  # no INFRAOPS_* safety — must not become hermetic trusted
                start_dispatcher=False,
            )
            self.assertTrue(stacked.get("production_path"))
            self.assertTrue(stacked.get("wired"))
            bus = stacked["event_bus"]
            ctx = bus.policy_context
            self.assertIsInstance(ctx, BusPolicyContext)
            # Empty environ → unknown safety fields (fail-closed), unlike trusted_policy.
            self.assertTrue(ctx.unknown_safety_fields())
            self.assertNotEqual(ctx.source, "hermetic_test")
            effects = {"n": 0}

            def handler(event):
                effects["n"] += 1
                return {"ok": True, "persisted": True}

            bus.register_consumer(
                consumer_id="mut",
                handler=handler,
                idempotency_key="reg-mut",
                mutates=True,
                kind="simulation",
                allowed_projections=("policy",),
            )
            bus.publish(
                infrastructure_event(
                    type="policy.decision",
                    source="t",
                    subject="s",
                    idempotency_key="r11-qa-boot",
                )
            )
            drained = bus.drain_outbox()
            self.assertEqual(effects["n"], 0)
            statuses = [r.get("status") for r in (drained.get("results") or [])]
            self.assertTrue(
                any(s in {"error", "policy_denied"} for s in statuses)
                or drained.get("retried", 0) >= 1
                or drained.get("dlq", 0) >= 1,
                msg=f"expected empty-environ fail-closed, got {drained}",
            )


if __name__ == "__main__":
    unittest.main()
