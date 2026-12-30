"""Durable self-heal sandbox lifecycle E2E (Twin/Memory/Policy/EDA).

No fabricated repairs. Physical writes forbidden. Draft #36 only.
"""
from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path

from resolver.application.adapters.self_healing import (
    AttestedHealVerificationPort,
    StaticHealAdapterRegistry,
    UnavailableTwinScenarioPort,
)
from resolver.application.adapters.self_healing_eda import EventStoreHealOutbox
from resolver.application.use_cases.self_healing_policy import SelfHealPolicyGate
from resolver.application.use_cases.self_healing_sandbox_lifecycle import (
    SelfHealSandboxLifecycle,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.self_healing import (
    SANDBOX_LIFECYCLE_STAGES,
    new_heal_observation,
)
from resolver.infrastructure.adapters.self_healing_memory import SqliteHealOutcomeMemoryPort
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.self_heal_sandbox_store import SqliteSelfHealSandboxStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from tests.helpers.self_healing_fakes import (
    FakeIndependentProbePort,
    StaticCascadePrecheckPort,
)


def _policy_ctx() -> BusPolicyContext:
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
        source="hermetic_sandbox",
    )


class Int003SandboxLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.db = root / "heal.db"
        self.store = SqliteSelfHealSandboxStore(self.db)
        self.event_store = SqliteEventStore(self.db)
        self.bus = SqliteEventBus(
            self.db,
            event_store=self.event_store,
            max_attempts=5,
            policy_context=_policy_ctx(),
        )
        self.outbox = EventStoreHealOutbox(event_store=self.event_store, event_bus=self.bus)
        self.memory = SqliteHealOutcomeMemoryPort(self.db)
        self.observer = FakeIndependentProbePort(
            {"dns_resolve": "ok", "dns_peer": "healthy", "process_active": "ok"}
        )
        self.lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(adapters=StaticHealAdapterRegistry()),
            cascade=StaticCascadePrecheckPort(),
            twin=UnavailableTwinScenarioPort(),
            memory=self.memory,
            verification=AttestedHealVerificationPort(),
            independent_observer=self.observer,
            outbox=self.outbox,
            event_store=self.event_store,
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_schema_migration_is_repeatable_and_preserves_legacy_runs(self):
        legacy_db = Path(self.tmp.name) / "legacy-heal.db"
        with closing(sqlite3.connect(legacy_db)) as db:
            db.execute(
                "CREATE TABLE self_heal_sandbox_runs("
                "run_id TEXT PRIMARY KEY, subject TEXT NOT NULL, "
                "correlation_id TEXT NOT NULL, status TEXT NOT NULL, "
                "current_stage TEXT NOT NULL, physical_writes INTEGER NOT NULL DEFAULT 0, "
                "execution_authorization INTEGER NOT NULL DEFAULT 0, "
                "fabricated INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, "
                "updated_at REAL NOT NULL)"
            )
            db.execute(
                "INSERT INTO self_heal_sandbox_runs VALUES(?,?,?,?,?,?,?,?,?,?)",
                ("legacy-run", "svc", "corr", "running", "detection", 0, 0, 0, 1.0, 2.0),
            )
            db.commit()

        migrated = SqliteSelfHealSandboxStore(legacy_db)
        migrated.ensure_schema()
        with closing(sqlite3.connect(legacy_db)) as db:
            columns = {
                row[1]
                for row in db.execute(
                    "PRAGMA table_info(self_heal_sandbox_runs)"
                ).fetchall()
            }
            self.assertIn("lease_until", columns)
            self.assertIn("lease_owner", columns)
            self.assertIn("fencing_token", columns)
            row = db.execute(
                "SELECT run_id, status, lease_until, lease_owner, fencing_token "
                "FROM self_heal_sandbox_runs"
            ).fetchone()
        self.assertEqual(row, ("legacy-run", "running", 0.0, "", 0))

    def test_full_lifecycle_fail_closed_without_live_observer(self):
        obs = new_heal_observation(
            subject="technitium-primary",
            source="dns_health",
            status="failed",
            adapter_id="technitium",
        )
        result = self.lifecycle.run(
            obs,
            expected_probes=["dns_resolve", "dns_peer"],
            observed_probes={"dns_resolve": "ok", "dns_peer": "healthy"},
            http_status_ok=True,
            require_twin_simulation=False,
            require_memory_persist=True,
        )
        # Injected attested test port is not independently anchored live evidence.
        self.assertFalse(result.ok)
        self.assertFalse(result.verified)
        self.assertTrue(result.rolled_back)
        self.assertTrue(result.memory_persisted)
        self.assertEqual(result.memory_status, "IMPLEMENTED")
        self.assertEqual(result.twin_status, "DEPENDENCY_BLOCKED")
        self.assertEqual(result.terminal_status, "rolled_back")
        self.assertFalse(result.physical_writes)
        self.assertFalse(result.fabricated)
        self.assertGreaterEqual(self.observer.calls, 1)
        for stage in SANDBOX_LIFECYCLE_STAGES:
            self.assertIn(stage, result.stages)
        run = self.store.get_run(result.run_id)
        self.assertIsNotNone(run)
        self.assertEqual(run["status"], "rolled_back")
        self.assertFalse(run["physical_writes"])
        self.assertFalse(run["fabricated"])
        outcome = self.store.get_outcome(result.run_id)
        self.assertFalse(outcome["verified"])
        self.assertTrue(outcome["rolled_back"])
        self.assertTrue(outcome["memory_persisted"])
        self.assertGreaterEqual(self.memory.count(), 1)
        stored = self.event_store.list_since(sequence=0, limit=100)
        types = {e.get("type") for e in stored}
        self.assertIn("recovery.heal.detected", types)
        self.assertIn("recovery.attempt.simulated", types)

    def test_caller_probes_without_observer_cannot_verify(self):
        lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(adapters=StaticHealAdapterRegistry()),
            cascade=StaticCascadePrecheckPort(),
            twin=UnavailableTwinScenarioPort(),
            memory=self.memory,
            verification=AttestedHealVerificationPort(),
            independent_observer=None,
            outbox=self.outbox,
            event_store=self.event_store,
        )
        obs = new_heal_observation(
            subject="dns-claim",
            source="dns_health",
            status="failed",
            adapter_id="technitium",
        )
        result = lifecycle.run(
            obs,
            expected_probes=["dns_resolve"],
            observed_probes={"dns_resolve": "ok"},
            http_status_ok=True,
        )
        self.assertFalse(result.verified)
        self.assertFalse(result.ok)
        self.assertTrue(result.rolled_back)

    def test_self_asserted_live_flags_cannot_complete_run(self):
        class FlagMintingObserver:
            def observe(self, *, plan_id, subject, expected_probes):
                return {
                    "attested": True,
                    "live_second_source": True,
                    "independently_anchored": True,
                    "fabricated": False,
                    "source": "minted_live",
                    "observed": {p: "ok" for p in expected_probes},
                }

        lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(adapters=StaticHealAdapterRegistry()),
            cascade=StaticCascadePrecheckPort(),
            twin=UnavailableTwinScenarioPort(),
            memory=self.memory,
            verification=AttestedHealVerificationPort(),
            independent_observer=FlagMintingObserver(),
            outbox=self.outbox,
            event_store=self.event_store,
        )
        obs = new_heal_observation(
            subject="dns-flags",
            source="dns_health",
            status="failed",
            adapter_id="technitium",
        )
        result = lifecycle.run(
            obs,
            expected_probes=["dns_resolve"],
            observed_probes={"dns_resolve": "ok"},
            http_status_ok=True,
            require_memory_persist=False,
        )
        self.assertFalse(result.verified)
        self.assertTrue(result.rolled_back)
        self.assertNotEqual(result.terminal_status, "completed")
        run = self.store.get_run(result.run_id)
        self.assertNotEqual(run["status"], "completed")
        outcome = self.store.get_outcome(result.run_id)
        self.assertFalse(outcome["verified"])

    def test_failed_verify_restores_sandbox_state_without_fabricating_success(self):
        observer = FakeIndependentProbePort({})  # second source saw failure
        lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(adapters=StaticHealAdapterRegistry()),
            cascade=StaticCascadePrecheckPort(),
            twin=UnavailableTwinScenarioPort(),
            memory=self.memory,
            verification=AttestedHealVerificationPort(),
            independent_observer=observer,
            outbox=self.outbox,
            event_store=self.event_store,
        )
        obs = new_heal_observation(
            subject="svc-1",
            source="health",
            status="failed",
            adapter_id="ubuntu_host",
        )
        result = lifecycle.run(
            obs,
            expected_probes=["process_active"],
            observed_probes={"process_active": "ok"},  # caller claim ignored
            http_status_ok=True,
            require_memory_persist=False,
        )
        self.assertFalse(result.ok)
        self.assertFalse(result.verified)
        self.assertTrue(result.rolled_back)
        self.assertEqual(result.terminal_status, "rolled_back")
        self.assertFalse(result.fabricated)
        self.assertIn("rollback", result.stages)
        outcome = self.store.get_outcome(result.run_id)
        self.assertTrue(outcome["rolled_back"])
        self.assertFalse(outcome["verified"])
        run = self.store.get_run(result.run_id)
        self.assertEqual(run["status"], "rolled_back")
        state = self.store.get_sandbox_state(result.run_id)
        self.assertTrue(state["restored"])
        self.assertFalse(state["applied"])
        self.assertEqual(state["current"].get("health"), "failed")
        rollback_stage = [s for s in self.store.list_stages(result.run_id) if s["stage"] == "rollback"][0]
        self.assertTrue(rollback_stage["detail"].get("sandbox_state_restored"))
        self.assertFalse(rollback_stage["detail"].get("simulated_rollback"))

    def test_require_twin_halts_honestly_when_unavailable(self):
        obs = new_heal_observation(
            subject="dns-1",
            source="dns",
            status="failed",
            adapter_id="technitium",
        )
        result = self.lifecycle.run(
            obs,
            expected_probes=["dns_resolve"],
            observed_probes={"dns_resolve": "ok"},
            require_twin_simulation=True,
        )
        self.assertFalse(result.ok)
        self.assertEqual(result.halted_stage, "simulation")
        self.assertIn("twin_simulation_unavailable", result.halt_reason or "")
        self.assertFalse(result.fabricated)

    def test_estop_blocks_policy_admission(self):
        obs = new_heal_observation(
            subject="svc-1",
            source="health",
            status="failed",
            adapter_id="ubuntu_host",
        )
        result = self.lifecycle.run(
            obs,
            emergency_stop=True,
            expected_probes=["process_active"],
            observed_probes={"process_active": "ok"},
        )
        self.assertFalse(result.ok)
        self.assertIn(result.halted_stage, {"policy_admission", "detection", "dependency_analysis"})
        self.assertFalse(result.physical_writes)

    def test_crash_orphan_reconcile_quarantines_running_run(self):
        lease = self.store.begin_run(run_id="hsand_orphan", subject="svc-crash",
                                     correlation_id="c1", worker_id="worker-orphan")
        self.store.save_sandbox_state(
            run_id="hsand_orphan",
            worker_id=lease["worker_id"],
            fencing_token=lease["fencing_token"],
            phase="pre",
            state={"applied": False, "health": "failed"},
        )
        self.store.save_sandbox_state(
            run_id="hsand_orphan",
            worker_id=lease["worker_id"],
            fencing_token=lease["fencing_token"],
            phase="applied",
            state={"applied": True, "health": "sandbox_applied"},
        )
        running = self.store.list_running()
        self.assertTrue(any(r["run_id"] == "hsand_orphan" for r in running))
        # In-flight lease must not be quarantined.
        live = self.store.reconcile_orphaned_runs()
        self.assertEqual(live["reconciled"], 0)
        self.assertIn("hsand_orphan", live["skipped_leased"])
        self.store.expire_lease("hsand_orphan", lease_until=0.0, updated_at=0.0)
        report = self.store.reconcile_orphaned_runs()
        self.assertEqual(report["reconciled"], 1)
        run = self.store.get_run("hsand_orphan")
        self.assertEqual(run["status"], "quarantined")
        outcome = self.store.get_outcome("hsand_orphan")
        self.assertFalse(outcome["verified"])
        self.assertTrue(outcome["rolled_back"])
        self.assertEqual(self.store.list_running(), ())

    def test_expired_worker_cannot_restore_state_before_reconciliation(self):
        lease = self.store.begin_run(run_id="hsand_expired", subject="svc-expired",
                                     correlation_id="c2", worker_id="worker-expired")
        self.store.save_sandbox_state(
            run_id="hsand_expired",
            worker_id=lease["worker_id"],
            fencing_token=lease["fencing_token"],
            phase="pre",
            state={"applied": False, "health": "failed"},
        )
        self.store.save_sandbox_state(
            run_id="hsand_expired",
            worker_id=lease["worker_id"],
            fencing_token=lease["fencing_token"],
            phase="applied",
            state={"applied": True, "health": "sandbox_applied"},
        )
        self.store.expire_lease("hsand_expired", lease_until=0.0, updated_at=0.0)
        with self.assertRaisesRegex(RuntimeError, "sandbox_lease_lost"):
            self.store.restore_sandbox_state(
                run_id="hsand_expired", worker_id=lease["worker_id"],
                fencing_token=lease["fencing_token"],
            )
        self.assertTrue(self.store.get_sandbox_state("hsand_expired")["applied"])

        report = self.store.reconcile_orphaned_runs()
        self.assertEqual(report["reconciled"], 1)
        self.assertFalse(self.store.get_sandbox_state("hsand_expired")["applied"])
        self.assertEqual(self.store.get_run("hsand_expired")["status"], "quarantined")

    def test_concurrent_lease_claims_have_one_fencing_winner(self):
        from concurrent.futures import ThreadPoolExecutor

        stamp = time.time()
        self.store.begin_run(
            run_id="hsand_claim_race", subject="svc-claim", correlation_id="c-claim",
            worker_id="worker-original", lease_seconds=30,
        )
        self.store.expire_lease("hsand_claim_race", lease_until=stamp - 1, updated_at=stamp)

        def claim(worker_id: str):
            try:
                return self.store.claim_run(
                    run_id="hsand_claim_race", worker_id=worker_id, now=stamp
                )
            except RuntimeError:
                return None

        with ThreadPoolExecutor(max_workers=8) as pool:
            claims = list(pool.map(claim, [f"worker-{i}" for i in range(8)]))
        winners = [claim for claim in claims if claim is not None]
        self.assertEqual(len(winners), 1)
        self.assertEqual(winners[0]["fencing_token"], 2)

    def test_stale_worker_cannot_mutate_after_same_owner_lease_transfer(self):
        stamp = time.time()
        lease = self.store.begin_run(
            run_id="hsand_fenced", subject="svc-fenced", correlation_id="c-fence",
            worker_id="worker-same", lease_seconds=30,
        )
        self.store.save_sandbox_state(
            run_id="hsand_fenced", worker_id="worker-same",
            fencing_token=lease["fencing_token"], phase="pre",
            state={"applied": False, "health": "before"},
        )
        self.store.save_sandbox_state(
            run_id="hsand_fenced", worker_id="worker-same",
            fencing_token=lease["fencing_token"], phase="applied",
            state={"applied": True, "health": "during"},
        )
        self.store.expire_lease("hsand_fenced", lease_until=stamp - 1, updated_at=stamp)
        replacement = self.store.claim_run(
            run_id="hsand_fenced", worker_id="worker-same", lease_seconds=30, now=stamp
        )
        self.assertGreater(replacement["fencing_token"], lease["fencing_token"])

        with self.assertRaisesRegex(RuntimeError, "sandbox_lease_lost"):
            self.store.save_sandbox_state(
                run_id="hsand_fenced", worker_id="worker-same",
                fencing_token=lease["fencing_token"], phase="applied",
                state={"applied": False, "health": "stale-write"},
            )
        with self.assertRaisesRegex(RuntimeError, "sandbox_lease_lost"):
            self.store.advance_stage(
                run_id="hsand_fenced", worker_id="worker-same",
                fencing_token=lease["fencing_token"], stage="stale-stage", status="ok",
            )
        with self.assertRaisesRegex(RuntimeError, "sandbox_lease_lost"):
            self.store.restore_sandbox_state(
                run_id="hsand_fenced", worker_id="worker-same",
                fencing_token=lease["fencing_token"],
            )
        with self.assertRaisesRegex(RuntimeError, "sandbox_lease_lost"):
            self.store.record_outcome(
                run_id="hsand_fenced", worker_id="worker-same",
                fencing_token=lease["fencing_token"], verified=False, rolled_back=False,
                memory_persisted=False, memory_status="unavailable", reason="stale-worker",
            )
        self.assertTrue(self.store.get_sandbox_state("hsand_fenced")["applied"])
        restored = self.store.restore_sandbox_state(
            run_id="hsand_fenced", worker_id=replacement["worker_id"],
            fencing_token=replacement["fencing_token"],
        )
        self.assertTrue(restored["sandbox_state_restored"])
        self.assertFalse(self.store.get_sandbox_state("hsand_fenced")["applied"])

    def test_orphan_reconciliation_rejects_invalid_time_inputs(self):
        for stale_after in (0, -1, float("nan"), float("inf"), True, "30"):
            with self.subTest(stale_after=stale_after):
                with self.assertRaisesRegex(ValueError, "stale_after_seconds_invalid"):
                    self.store.reconcile_orphaned_runs(
                        stale_after_seconds=stale_after
                    )
        for now in (float("nan"), float("inf"), True, "now"):
            with self.subTest(now=now):
                with self.assertRaisesRegex(ValueError, "reconciliation_time_invalid"):
                    self.store.reconcile_orphaned_runs(now=now)

    def test_stage_and_event_share_transaction(self):
        obs = new_heal_observation(
            subject="dns-atomic",
            source="dns",
            status="failed",
            adapter_id="technitium",
        )
        result = self.lifecycle.run(
            obs,
            expected_probes=["dns_resolve"],
            require_memory_persist=False,
        )
        stored = self.event_store.list_since(sequence=0, limit=50)
        self.assertGreaterEqual(len(stored), 1)
        stages = self.store.list_stages(result.run_id)
        self.assertTrue(any(s["stage"] == "detection" for s in stages))

    def test_memory_halt_after_restore_keeps_rolled_back(self):
        from resolver.application.adapters.self_healing import UnavailableHealOutcomeMemoryPort

        lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(adapters=StaticHealAdapterRegistry()),
            cascade=StaticCascadePrecheckPort(),
            twin=UnavailableTwinScenarioPort(),
            memory=UnavailableHealOutcomeMemoryPort(),
            verification=AttestedHealVerificationPort(),
            independent_observer=None,
            outbox=self.outbox,
            event_store=self.event_store,
        )
        obs = new_heal_observation(
            subject="svc-mem",
            source="health",
            status="failed",
            adapter_id="ubuntu_host",
        )
        result = lifecycle.run(
            obs,
            expected_probes=["process_active"],
            require_memory_persist=True,
        )
        self.assertFalse(result.verified)
        self.assertTrue(result.rolled_back)
        outcome = self.store.get_outcome(result.run_id)
        self.assertTrue(outcome["rolled_back"])
        state = self.store.get_sandbox_state(result.run_id)
        self.assertTrue(state["restored"])

    def test_event_append_failure_rolls_back_stage(self):
        original = self.event_store.append_on_connection

        def boom(db, event):
            raise RuntimeError("append_failed")

        self.event_store.append_on_connection = boom  # type: ignore[method-assign]
        obs = new_heal_observation(
            subject="dns-append-fail",
            source="dns",
            status="failed",
            adapter_id="technitium",
        )
        with self.assertRaises(RuntimeError):
            self.lifecycle.run(obs, expected_probes=["dns_resolve"])
        self.event_store.append_on_connection = original  # type: ignore[method-assign]
        self.assertEqual(self.store.list_running(), ())
        stored = self.event_store.list_since(sequence=0, limit=200)
        subjects = {e.get("subject") for e in stored}
        self.assertNotIn("dns-append-fail", subjects)

    def test_lifecycle_wires_reconcile_and_skips_leased_inflight(self):
        self.store.begin_run(run_id="hsand_live", subject="live", correlation_id="c-live",
                             worker_id="worker-live")
        obs = new_heal_observation(
            subject="dns-lease",
            source="dns",
            status="failed",
            adapter_id="technitium",
        )
        self.lifecycle.run(obs, expected_probes=["dns_resolve"], require_memory_persist=False)
        live = self.store.get_run("hsand_live")
        self.assertEqual(live["status"], "running")

    def test_adapter_execute_exception_quarantines_run(self):
        class BoomRouter:
            def production_maps_empty(self):
                return True

            def dry_run(self, *, signal, plan_id=None):
                from resolver.application.adapters.self_healing import HealDeviceAdapterRouter

                return HealDeviceAdapterRouter().dry_run(signal=signal, plan_id=plan_id)

            def execute(self, *, signal, plan_id=None):
                raise ValueError("adapter_execute_boom")

        lifecycle = SelfHealSandboxLifecycle(
            store=self.store,
            policy=SelfHealPolicyGate(adapters=StaticHealAdapterRegistry()),
            cascade=StaticCascadePrecheckPort(),
            twin=UnavailableTwinScenarioPort(),
            memory=self.memory,
            verification=AttestedHealVerificationPort(),
            independent_observer=None,
            outbox=self.outbox,
            event_store=self.event_store,
            adapters=BoomRouter(),
        )
        obs = new_heal_observation(
            subject="svc-boom",
            source="health",
            status="failed",
            adapter_id="ubuntu_host",
        )
        with self.assertRaises(ValueError):
            lifecycle.run(obs, expected_probes=["process_active"])
        self.assertEqual(self.store.list_running(), ())


if __name__ == "__main__":
    unittest.main()
