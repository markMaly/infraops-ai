"""Phase XXXII — Technitium autonomous recovery, modes, reservations, deploy readiness."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from resolver.adapter_priority import TECHNITIUM_CONTRACT_TARGET
from resolver.enrollment_lifecycle import computed_contract_digest
from resolver.operating_modes import CANONICAL_OPERATING_MODES, operating_mode_name, resolve_operating_mode
from resolver.phase29_worker_adapters import continuous_worker_adapter_tick, phase29_adapter_snapshot
from resolver.recovery_orchestration import reservation_lifecycle_snapshot, reserve_recovery_target
from resolver.technitium_autonomous_recovery import (
    TECHNITIUM_AUTONOMOUS_STEPS,
    execute_technitium_autonomous_recovery,
    technitium_autonomous_step_catalog,
)
from scripts.zero_touch_deploy import deploy_readiness_checklist


class Phase32Audits(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.tmp = tempfile.mkdtemp()
        self.lock_db = str(Path(self.tmp) / "lock.sqlite")
        self.enroll_db = str(Path(self.tmp) / "enroll.sqlite")
        self.fence_db = str(Path(self.tmp) / "fence.sqlite")
        self.ledger_db = str(Path(self.tmp) / "ledger.sqlite")

    def test_21_step_catalog(self):
        catalog = technitium_autonomous_step_catalog()
        self.assertEqual(len(TECHNITIUM_AUTONOMOUS_STEPS), 21)
        self.assertEqual(len(catalog), 21)
        self.assertEqual(catalog[0]["id"], "validate_trusted_dns_identity")
        self.assertEqual(catalog[-1]["id"], "handle_orphaned_lock_fail_closed")

    def test_technitium_contract_registered(self):
        digest = computed_contract_digest(TECHNITIUM_CONTRACT_TARGET, "v1")
        self.assertIsInstance(digest, str)
        self.assertEqual(len(digest), 64)

    def test_zone_wipe_and_dual_disruptive_denied(self):
        transport = MagicMock()
        transport.contract_payload.return_value = {
            "target": TECHNITIUM_CONTRACT_TARGET,
            "version": "v1",
            "operation": "start",
        }
        transport.resource_id.return_value = "systemd:technitium.service"
        wiped = execute_technitium_autonomous_recovery(
            lock_database=self.lock_db,
            enrollment_database=self.enroll_db,
            requested_peer="dns1",
            action="zone_wipe",
            dispatch="a" * 64,
            fence_token=1,
            device_id="dns1",
            resource_id="systemd:technitium.service",
            release_commit_sha="b" * 40,
            independent_peer_probe=lambda _p: {"udp_ok": True, "tcp_ok": True, "peer_healthy": True},
            emergency_stop_probe=lambda: False,
            transport=transport,
            fence_database=self.fence_db,
            ledger_database=self.ledger_db,
            incident="i1",
            generation=1,
            expected_owner="owner",
            peer_action_other="restart",
            now=self.now,
        )
        self.assertEqual(wiped["reason"], "technitium_zone_wipe_forbidden")
        dual = execute_technitium_autonomous_recovery(
            lock_database=self.lock_db,
            enrollment_database=self.enroll_db,
            requested_peer="dns1",
            action="restart",
            dispatch="c" * 64,
            fence_token=2,
            device_id="dns1",
            resource_id="systemd:technitium.service",
            release_commit_sha="b" * 40,
            independent_peer_probe=lambda _p: {"udp_ok": True, "tcp_ok": True, "peer_healthy": True},
            emergency_stop_probe=lambda: False,
            transport=transport,
            fence_database=self.fence_db,
            ledger_database=self.ledger_db,
            incident="i1",
            generation=1,
            expected_owner="owner",
            peer_action_other="stop",
            now=self.now,
        )
        self.assertEqual(dual["reason"], "dual_technitium_disruptive_forbidden")

    def test_autonomous_recovery_blocks_without_enrollment(self):
        transport = MagicMock()
        transport.contract_payload.return_value = {
            "target": TECHNITIUM_CONTRACT_TARGET,
            "version": "v1",
            "operation": "start",
        }
        transport.resource_id.return_value = "systemd:technitium.service"

        def probe(peer):
            return {
                "udp_ok": True,
                "tcp_ok": True,
                "peer_healthy": True,
                "address": "192.168.7.23" if peer == "dns2" else "192.168.7.36",
                "name": "canary.",
                "observed_a": "10.0.0.1",
                "identity": ".23" if peer == "dns2" else ".36",
                "observed": self.now,
                "topology_generation": 1,
            }

        out = execute_technitium_autonomous_recovery(
            lock_database=self.lock_db,
            enrollment_database=self.enroll_db,
            requested_peer="dns1",
            action="restart",
            dispatch="d" * 64,
            fence_token=3,
            device_id="dns1",
            resource_id="systemd:technitium.service",
            release_commit_sha="b" * 40,
            independent_peer_probe=probe,
            emergency_stop_probe=lambda: False,
            transport=transport,
            fence_database=self.fence_db,
            ledger_database=self.ledger_db,
            incident="i1",
            generation=1,
            expected_owner="owner",
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now,
        )
        self.assertEqual(out["status"], "blocked")
        self.assertFalse(out["authorize_mutation"])
        self.assertTrue(out["production_registries_empty"])
        self.assertEqual(len(out["step_catalog"]), 21)

    def test_operating_mode_rename(self):
        self.assertEqual(operating_mode_name("mode1"), "Autonomous")
        self.assertEqual(operating_mode_name("Mode 2"), "Automatic")
        self.assertEqual(operating_mode_name("monitoring_only"), "Monitoring Only")
        auto = resolve_operating_mode(mode="mode1", rollback_on_failure=True, mutations=True)
        self.assertEqual(auto["name"], "Autonomous")
        self.assertEqual(auto["legacy_mode"], "Mode 1")
        self.assertEqual(len(CANONICAL_OPERATING_MODES), 3)

    def test_reservation_lifecycle_durable(self):
        db = str(Path(self.tmp) / "res.sqlite")
        # Minimal case table for reserve_recovery_target.
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "CREATE TABLE resolver_cases (id TEXT, generation INTEGER, phase TEXT, grafana TEXT, PRIMARY KEY(id, generation))"
            )
            conn.execute(
                "INSERT INTO resolver_cases VALUES ('inc',1,'resolving','firing')"
            )
        claimed = reserve_recovery_target(
            db, "service:technitium", "inc", 1, "e" * 64, now=self.now
        )
        self.assertEqual(claimed, "claimed")
        snap = reservation_lifecycle_snapshot(db, now=self.now)
        self.assertTrue(snap["ok"])
        self.assertFalse(snap["in_memory"])
        self.assertTrue(snap["durable_ledger"])
        self.assertEqual(snap["counts"]["claimed"], 1)

    def test_deploy_readiness_checklist(self):
        denied = deploy_readiness_checklist()
        self.assertEqual(denied["decision"], "NO_GO")
        ok = deploy_readiness_checklist(
            signature_ok=True,
            authorization={
                "authorized": True,
                "scope": "software_install_only",
                "physical_writes": False,
            },
            candidate_sha="a" * 40,
            authorized_sha="a" * 40,
            emergency_stop={"state": "clear", "active": False, "blocks_mutation": False},
            backup_configured=True,
            migrate_configured=True,
            health_configured=True,
            process_verify_configured=True,
            rollback_configured=True,
            quarantine_durable=True,
            unaccepted_recovery_activation=False,
            auto_clear_emergency_stop=False,
        )
        self.assertEqual(ok["decision"], "GO", ok)
        self.assertTrue(ok["production_registries_empty"])

    def test_worker_phase_and_modes(self):
        tick = continuous_worker_adapter_tick(
            cases=[{"id": "c0", "device": "core", "phase": "ready", "adapter": "systemd", "next_at": 1}],
            topology_by_device={"core": {"level": "P0", "rank": 0}},
            now=self.now,
        )
        self.assertEqual(tick["phase"], 32)
        self.assertEqual(tick["operating_mode"]["name"], "Autonomous")
        snap = phase29_adapter_snapshot()
        self.assertEqual(snap["phase"], 32)
        self.assertEqual(snap["operating_modes"][0]["name"], "Autonomous")

    def test_e2e_matrix_smoke_no_duplicate_planner_authority(self):
        """Hermetic E2E matrix §12 items that must stay fail-closed / recommend-only."""
        from resolver.production_adapter_runtime import continuous_worker_drive_accepted_recovery

        blocked = continuous_worker_drive_accepted_recovery(
            plan={"authorize_mutation": True},
            adapter_id="technitium",
            transport=MagicMock(),
            dispatch="f" * 64,
            fence_token=1,
            fence_database=self.fence_db,
            ledger_database=self.ledger_db,
            incident="i",
            generation=1,
            expected_owner="o",
            enrollment_database=self.enroll_db,
            device_id="d",
            release_commit_sha="a" * 40,
            independent_verifier=lambda **k: {"ok": True},
        )
        self.assertEqual(blocked["reason"], "planner_mutation_authority_forbidden")


if __name__ == "__main__":
    unittest.main()
