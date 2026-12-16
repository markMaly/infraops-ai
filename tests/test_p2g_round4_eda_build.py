"""Round 4 independent audit NO-GO remedia — EDA-002/010/011/015 + PERF/ARCH/BUILD."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from resolver.bootstrap.phase2_wiring import wire_event_bus_stack
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


class Eda002PersistentConsumerClaimsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-claim",
            auto_recover_on_start=False,
            lease_seconds=2.0,
        )
        self.calls = {"n": 0}

    def tearDown(self):
        self.tmp.cleanup()

    def test_consumer_claim_table_and_concurrent_replay_dispatch(self):
        def handler(event):
            self.calls["n"] += 1
            time.sleep(0.02)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="c1",
            handler=handler,
            idempotency_key="reg-c1",
        )
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="x",
                idempotency_key="r4-002-1",
            )
        )
        self.assertTrue(pub["published"])
        errors: list[BaseException] = []

        def drain():
            try:
                self.bus.drain_outbox()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        def replay():
            try:
                self.bus.replay()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [
            threading.Thread(target=drain),
            threading.Thread(target=drain),
            threading.Thread(target=replay),
            threading.Thread(target=replay),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        # Exactly one successful effect despite concurrent replay/dispatch.
        self.assertEqual(self.calls["n"], 1)
        with sqlite3.connect(self.db) as db:
            rows = db.execute(
                "SELECT consumer_id, event_id, status FROM bus_consumer_claims"
            ).fetchall()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], "c1")
        self.assertEqual(rows[0][2], "completed")
        self.assertGreaterEqual(self.bus.metrics()["consumer_claims_acquired"], 1)
        self.assertGreaterEqual(self.bus.metrics()["consumer_claims_completed"], 1)

    def test_transactional_idempotent_effects_no_double_receipt(self):
        def handler(event):
            self.calls["n"] += 1
            return {"ok": True, "persisted": True, "effect": "once"}

        self.bus.register_consumer(
            consumer_id="idem",
            handler=handler,
            idempotency_key="reg-idem",
        )
        self.bus.publish(
            infrastructure_event(
                type="incident.evidence_pack",
                source="test",
                subject="i",
                idempotency_key="r4-002-2",
            )
        )
        self.bus.drain_outbox()
        before = self.calls["n"]
        self.assertEqual(before, 1)
        again = self.bus.replay()
        self.assertGreaterEqual(again.get("duplicates", 0), 1)
        self.assertEqual(self.calls["n"], before)


class Eda010RenewFailCancelsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w-renew",
            auto_recover_on_start=False,
            lease_seconds=0.15,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_renew_failure_stops_ack(self):
        calls = {"n": 0, "acked": 0}

        def long_handler(event):
            calls["n"] += 1
            # Expire the lease mid-handler so renew fails → cancel → no ack.
            with sqlite3.connect(self.db) as db:
                db.execute(
                    "UPDATE bus_outbox SET lease_expires_at=? WHERE status='processing'",
                    (time.time() - 1.0,),
                )
                db.commit()
            time.sleep(0.25)
            return {"ok": True, "persisted": True}

        self.bus.register_consumer(
            consumer_id="long",
            handler=long_handler,
            idempotency_key="reg-long",
        )
        self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="slow",
                idempotency_key="r4-010-1",
            )
        )
        drained = self.bus.drain_outbox()
        self.assertEqual(calls["n"], 1)
        # Must not leave a durable receipt after cancel.
        with sqlite3.connect(self.db) as db:
            receipts = db.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
        self.assertEqual(receipts, 0)
        self.assertGreaterEqual(self.bus.metrics()["lease_cancellations"], 1)
        # Delivery should surface as error/retry path, not clean delivered-only success.
        statuses = [r.get("status") for r in (drained.get("results") or [])]
        self.assertTrue(
            any(s == "error" for s in statuses) or drained.get("retried", 0) >= 1,
            msg=f"expected cancel/error path, got {drained}",
        )


class Eda011LeaseExpiryEnforcementTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.bus = SqliteEventBus(
            self.db,
            worker_id="w1",
            auto_recover_on_start=False,
            lease_seconds=1.0,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_renew_of_expired_lease(self):
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="t",
                idempotency_key="r4-011-1",
            )
        )
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() - 5.0, 7, pub["outbox_id"]),
            )
            db.commit()
        result = self.bus.renew_lease(int(pub["outbox_id"]), 7)
        self.assertFalse(result["renewed"])
        self.assertEqual(result["reason"], "lease_expired")

    def test_complete_requires_non_expired_lease_and_fence(self):
        pub = self.bus.publish(
            infrastructure_event(
                type="discovery.observation",
                source="test",
                subject="t",
                idempotency_key="r4-011-2",
            )
        )
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE bus_outbox SET status='processing', claimed_by=?, "
                "lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (self.bus.worker_id, time.time() - 1.0, 3, pub["outbox_id"]),
            )
            db.commit()
        ok = self.bus._complete_outbox(
            outbox_id=int(pub["outbox_id"]),
            status="done",
            fencing_token=3,
        )
        self.assertFalse(ok)
        # Wrong fence also rejected even with fresh lease.
        with sqlite3.connect(self.db) as db:
            db.execute(
                "UPDATE bus_outbox SET lease_expires_at=?, fencing_token=? WHERE outbox_id=?",
                (time.time() + 30, 3, pub["outbox_id"]),
            )
            db.commit()
        ok2 = self.bus._complete_outbox(
            outbox_id=int(pub["outbox_id"]),
            status="done",
            fencing_token=99,
        )
        self.assertFalse(ok2)


class Eda015RebuildItemsUnifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Path(self.tmp.name) / "eda.db"
        self.store = SqliteEventStore(self.db)

    def tearDown(self):
        self.tmp.cleanup()

    def _append(self, n: int, prefix: str) -> None:
        for i in range(n):
            self.store.append(
                infrastructure_event(
                    type="discovery.observation",
                    source="test",
                    subject=f"s-{i}",
                    idempotency_key=f"{prefix}-{i}",
                )
            )

    def test_rebuild_writes_items_atomic_and_matches_incremental(self):
        self._append(20, "rb")
        rebuilt = self.store.rebuild_projection("infrastructure")
        self.assertEqual(rebuilt.get("storage"), "infra_projection_items")
        self.assertFalse(rebuilt.get("cas_skipped"))
        with sqlite3.connect(self.db) as db:
            item_count = db.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name=?",
                ("infrastructure",),
            ).fetchone()[0]
            meta = json.loads(
                db.execute(
                    "SELECT snapshot FROM infra_projections WHERE name=?",
                    ("infrastructure",),
                ).fetchone()[0]
            )
        self.assertEqual(item_count, rebuilt["count"])
        self.assertEqual(meta.get("storage"), "infra_projection_items")

        # Incremental path on a fresh store must match rebuild item set.
        db2 = Path(self.tmp.name) / "inc.db"
        store2 = SqliteEventStore(db2)
        for i in range(20):
            ev = infrastructure_event(
                type="discovery.observation",
                source="test",
                subject=f"s-{i}",
                idempotency_key=f"inc-{i}",
            )
            # Align sequences via append then apply from store rows.
            store2.append(ev)
        for row in store2.iter_since(sequence=0, batch_size=100):
            store2.apply_projection_event("infrastructure", row)
        snap_r = self.store.projection_snapshot("infrastructure")
        snap_i = store2.projection_snapshot("infrastructure")
        self.assertEqual(snap_r["snapshot"]["item_count"], snap_i["snapshot"]["item_count"])
        ids_r = {it["event_id"] for it in snap_r["snapshot"]["items"]}
        # Different event_ids (different stores) — compare counts + storage model.
        self.assertEqual(snap_r["snapshot"].get("item_count"), 20)
        self.assertEqual(snap_i["snapshot"].get("item_count"), 20)

    def test_rebuild_migration_from_legacy_json_snapshot(self):
        self._append(5, "mig")
        # Corrupt/legacy: JSON snapshot without items table rows.
        with sqlite3.connect(self.db) as db:
            db.execute(
                """
                INSERT INTO infra_projections(name, rebuilt_at, last_sequence, projection_version, snapshot)
                VALUES(?,?,?,?,?)
                """,
                (
                    "infrastructure",
                    time.time(),
                    5,
                    1,
                    json.dumps(
                        {
                            "projection": "infrastructure",
                            "items": [{"event_id": "legacy-only"}],
                            "storage": "legacy_json",
                        }
                    ),
                ),
            )
            db.commit()
        rebuilt = self.store.rebuild_projection("infrastructure")
        with sqlite3.connect(self.db) as db:
            items = db.execute(
                "SELECT event_id FROM infra_projection_items WHERE name=?",
                ("infrastructure",),
            ).fetchall()
        self.assertEqual(len(items), rebuilt["count"])
        self.assertNotIn(("legacy-only",), items)

    def test_concurrent_rebuild_cas(self):
        self._append(50, "cas")
        results: list[dict] = []

        def run():
            results.append(self.store.rebuild_projection("infrastructure"))

        threads = [threading.Thread(target=run) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(results), 4)
        final = self.store.projection_snapshot("infrastructure")
        self.assertEqual(final["snapshot"]["item_count"], 50)
        with sqlite3.connect(self.db) as db:
            n = db.execute(
                "SELECT COUNT(*) FROM infra_projection_items WHERE name=?",
                ("infrastructure",),
            ).fetchone()[0]
        self.assertEqual(n, 50)


class Perf002Arch004LifecycleTests(unittest.TestCase):
    def test_lifecycle_states_and_incremental_counters(self):
        with tempfile.TemporaryDirectory() as tmp:
            stack = wire_event_bus_stack(Path(tmp) / "w.db", worker_id="life")
            bus = stack["event_bus"]
            disp = stack["dispatcher"]
            from resolver.infrastructure.persistence.event_bus_lifecycle import (
                verify_eda_lifecycle,
            )

            life = stack.get("lifecycle") or verify_eda_lifecycle(stack)
            self.assertIn("lifecycle_state", life)
            self.assertEqual(life["lifecycle_state"], "configured")
            self.assertEqual(
                list(life["lifecycle_states"]),
                ["configured", "healthy", "processing", "degraded", "stopped"],
            )
            health0 = disp.health()
            self.assertEqual(health0["lifecycle_state"], "configured")
            started = disp.start()
            self.assertIn(started["lifecycle_state"], {"healthy", "processing"})
            bus.register_consumer(
                consumer_id="obs",
                handler=lambda e: {"ok": True, "persisted": True},
                idempotency_key="reg-obs",
            )
            bus.publish(
                infrastructure_event(
                    type="discovery.observation",
                    source="test",
                    subject="p",
                    idempotency_key="r4-perf-1",
                )
            )
            # Force a drain cycle so counters move.
            bus.drain_outbox()
            metrics = bus.metrics()
            self.assertIn("consumer_claims_acquired", metrics)
            self.assertGreaterEqual(metrics["consumer_claims_acquired"], 1)
            self.assertGreaterEqual(metrics["consumer_claims_completed"], 1)
            self.assertGreaterEqual(metrics["delivered"], 1)
            stopped = disp.stop(timeout=2.0)
            self.assertEqual(stopped["lifecycle_state"], "stopped")
            self.assertEqual(disp.health()["lifecycle_state"], "stopped")


class Build002BindDigestTests(unittest.TestCase):
    def test_candidate_bind_agent_sha_matches_generator(self):
        import sys

        root = Path(__file__).resolve().parents[1]
        sys.path.insert(0, str(root / "scripts"))
        from release_agent_artifact import generate_release_agent_v2381

        # Authoritative BUILD-003 bind on main must stay frozen (24a1031c…).
        # Feature tips may ship tip-local overrides; stacked Integration tips
        # prefer the tip-local matching generate_release_agent_v2381().
        auth_path = root / "docs" / "v2381" / "aud-r4-08-v2381-candidate-bind.json"
        auth = json.loads(auth_path.read_text(encoding="utf-8"))
        self.assertTrue(
            str((auth.get("build_inputs") or {}).get("app_py_sha256") or "").startswith(
                "24a1031c"
            ),
            msg="authoritative BUILD-003 agent bind must remain 24a1031c…",
        )
        self.assertEqual(
            auth.get("exact_image_frozen"),
            "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
        )
        self.assertFalse(auth.get("overwrites_f98a2ed9"))
        self.assertFalse(auth.get("production_go"))

        tip_local_candidates = []
        for candidate in sorted(
            root.glob("docs/v2381/*-tip-local/aud-r4-08-v2381-candidate-bind.json")
        ):
            data = json.loads(candidate.read_text(encoding="utf-8"))
            if data.get("tip_local_only") is True:
                tip_local_candidates.append((candidate, data))
        generated = generate_release_agent_v2381()
        want = str(generated.get("agent_sha256") or "")
        bind_path = auth_path
        bind = auth
        for candidate, data in tip_local_candidates:
            app = str((data.get("build_inputs") or {}).get("app_py_sha256") or "")
            if want and app == want:
                bind_path = candidate
                bind = data
                break
        else:
            if tip_local_candidates:
                bind_path, bind = tip_local_candidates[0]
        self.assertEqual(
            bind["build_inputs"]["app_py_sha256"],
            generated["agent_sha256"],
            msg="active candidate bind (tip-local if present) must match tip generator",
        )
        self.assertEqual(
            bind["build_inputs"]["executor_sha256"],
            generated["executor_sha256"],
        )
        self.assertEqual(
            bind["build_inputs"]["release_content_sha256"],
            generated["release_content_sha256"],
        )
        self.assertEqual(
            bind["exact_image_frozen"],
            "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca",
        )
        self.assertFalse(bind.get("overwrites_f98a2ed9"))
        self.assertFalse(bind.get("production_go"))
        if bind_path != auth_path:
            self.assertTrue(bind.get("tip_local_only") is True)
            self.assertEqual(
                bind.get("authoritative_release_bind"),
                "docs/v2381/aud-r4-08-v2381-candidate-bind.json",
            )
            self.assertNotEqual(
                bind["build_inputs"]["app_py_sha256"],
                auth["build_inputs"]["app_py_sha256"],
            )


if __name__ == "__main__":
    unittest.main()
