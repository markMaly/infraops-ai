"""Phase XXXIV — verify-before-finalize, durable release, mandatory DNS reservation."""
from __future__ import annotations

import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

from resolver.adapter_priority import TECHNITIUM_CONTRACT_TARGET, technitium_release_redundancy_lock
from resolver.phase29_worker_adapters import continuous_worker_adapter_tick, phase29_adapter_snapshot
from resolver.recovery_orchestration import reserve_authoritative_dns_peer
from resolver.technitium_autonomous_recovery import (
    both_dns_health_contract,
    execute_technitium_autonomous_recovery,
)
from scripts.zero_touch_deploy import deploy_readiness_checklist


def _probe(now, peer):
    return {
        "udp_ok": True,
        "tcp_ok": True,
        "peer_healthy": True,
        "address": "192.168.7.23" if peer == "dns2" else "192.168.7.36",
        "name": "canary.",
        "observed_a": "10.0.0.1",
        "udp_answer_a": "10.0.0.1",
        "tcp_answer_a": "10.0.0.1",
        "identity": ".23" if peer == "dns2" else ".36",
        "observed": now,
        "topology_generation": 1,
        "verifier_id": "hermetic-verifier",
    }


class Phase34Audits(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.tmp = tempfile.mkdtemp()
        self.lock_db = str(Path(self.tmp) / "lock.sqlite")
        self.enroll_db = str(Path(self.tmp) / "enroll.sqlite")
        self.fence_db = str(Path(self.tmp) / "fence.sqlite")
        self.ledger_db = str(Path(self.tmp) / "ledger.sqlite")
        self.res_db = str(Path(self.tmp) / "res.sqlite")
        with closing(sqlite3.connect(self.res_db)) as db, db:
            db.execute(
                "CREATE TABLE resolver_cases (id TEXT, generation INTEGER, phase TEXT, grafana TEXT, PRIMARY KEY(id, generation))"
            )
            db.execute("INSERT INTO resolver_cases VALUES ('i1',1,'resolving','firing')")
        self.transport = MagicMock()
        self.transport.contract_payload.return_value = {
            "target": TECHNITIUM_CONTRACT_TARGET,
            "version": "v1",
            "operation": "start",
        }
        self.transport.resource_id.return_value = "systemd:technitium.service"

    def _exec(self, **kwargs):
        base = dict(
            lock_database=self.lock_db,
            enrollment_database=self.enroll_db,
            requested_peer="dns1",
            action="start",
            dispatch="a" * 64,
            fence_token=1,
            device_id="dns1",
            resource_id="systemd:technitium.service",
            release_commit_sha="b" * 40,
            independent_peer_probe=lambda p: _probe(self.now, p),
            emergency_stop_probe=lambda: False,
            transport=self.transport,
            fence_database=self.fence_db,
            ledger_database=self.ledger_db,
            incident="i1",
            generation=1,
            expected_owner="owner",
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now,
            reservation_database=self.res_db,
            rollback_on_failure=False,
        )
        base.update(kwargs)
        return execute_technitium_autonomous_recovery(**base)

    def test_bug001_engine_verified_before_dns_quarantines(self):
        with patch(
            "resolver.technitium_autonomous_recovery.technitium_redundancy_guard",
            return_value={
                "allowed": True,
                "peer_evidence": {**_probe(self.now, "dns2"), "record_match": True},
                "lock": {"acquired": True},
            },
        ), patch(
            "resolver.technitium_autonomous_recovery.continuous_worker_drive_accepted_recovery",
            return_value={"status": "verified", "handoff": "x"},  # early finalize without defer flag
        ):
            out = self._exec()
        self.assertEqual(out["reason"], "finalize_before_dns_verify")
        self.assertFalse(out.get("verified"))

    def test_bug002_post_mutation_not_before(self):
        mutation_started = self.now
        stale = both_dns_health_contract(
            probe=lambda p: {**_probe(mutation_started - 5, p), "observed": mutation_started - 5},
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=mutation_started + 1,
            not_before=mutation_started,
        )
        self.assertFalse(stale["ok"])
        self.assertTrue(any("stale_pre_mutation" in r for r in stale["reasons"]))

    def test_bug003_mandatory_reservation_and_exclusion(self):
        blocked = self._exec(reservation_database=None)
        self.assertEqual(blocked["reason"], "dns_reservation_required")
        claimed = reserve_authoritative_dns_peer(
            self.res_db, peer="dns1", incident="i1", generation=1, dispatch="e" * 64, now=self.now
        )
        self.assertEqual(claimed, "claimed")
        with closing(sqlite3.connect(self.res_db)) as db, db:
            db.execute("INSERT INTO resolver_cases VALUES ('i2',1,'resolving','firing')")
        excluded = reserve_authoritative_dns_peer(
            self.res_db, peer="dns2", incident="i2", generation=1, dispatch="f" * 64, now=self.now
        )
        self.assertEqual(excluded, "redundancy_exclusion")

    def test_bug004_release_requires_durable_proof(self):
        denied = technitium_release_redundancy_lock(
            self.lock_db,
            peer="dns1",
            dispatch="a" * 64,
            fence_token=1,
            terminal_ok=True,
            both_dns_verified=False,
        )
        self.assertEqual(denied["reason"], "both_dns_verified_required")
        denied2 = technitium_release_redundancy_lock(
            self.lock_db,
            peer="dns1",
            dispatch="a" * 64,
            fence_token=1,
            terminal_ok=True,
            both_dns_verified=True,
        )
        self.assertEqual(denied2["reason"], "durable_ledger_required")

    def test_bug006_technitium_no_generic_rollback(self):
        from resolver.software_rollback_contracts import SOFTWARE_ROLLBACK_SPECS
        from resolver.mode1_runtime_registration import mode1_automatic_rollback_authorized

        spec = SOFTWARE_ROLLBACK_SPECS[("technitium-enrolled-start", "v1")]
        self.assertEqual(spec.rollback_operation, "none")
        gate = mode1_automatic_rollback_authorized(
            enrollment_database=self.enroll_db,
            target="technitium-enrolled-start",
            version="v1",
            device_id="dns1",
            resource_id="systemd:technitium.service",
            release_commit_sha="a" * 40,
        )
        self.assertEqual(gate["reason"], "technitium_generic_rollback_forbidden")

    def test_bug006_adapter_blocks_rollback_on_failure(self):
        from resolver.phase24_runtime_integration import execute_supported_software_adapter

        blocked = execute_supported_software_adapter(
            adapter_id="technitium",
            transport=self.transport,
            dispatch="a" * 64,
            fence_token=1,
            fence_database=self.fence_db,
            ledger_database=self.ledger_db,
            incident="i",
            generation=1,
            expected_owner="o",
            enrollment_database=self.enroll_db,
            device_id="d",
            release_commit_sha="a" * 40,
            independent_verifier=lambda phase=None: {"ok": True},
            rollback_on_failure=True,
        )
        self.assertEqual(blocked["reason"], "technitium_generic_rollback_forbidden")

    def test_worker_phase34_and_modes(self):
        tick = continuous_worker_adapter_tick(
            cases=[{"id": "c0", "device": "core", "phase": "ready", "adapter": "systemd", "next_at": 1}],
            topology_by_device={"core": {"level": "P0", "rank": 0}},
            now=self.now,
        )
        self.assertIn(tick["phase"], (34, 35, 36))
        self.assertEqual(tick["operating_mode"]["name"], "Autonomous")
        snap = phase29_adapter_snapshot()
        self.assertIn(snap["phase"], (34, 35, 36))

    def test_fibaro_ro_metrics_rendered(self):
        from resolver.readiness_observability import render_prometheus_metrics

        text = render_prometheus_metrics(
            {
                "ready": False,
                "fibaro_controller_ok": 1,
                "fibaro_resources": 3,
                "fibaro_actuators_enabled": False,
                "worker_heartbeats": [],
            }
        )
        self.assertIn("infraops_fibaro_controller_ok", text)
        self.assertIn("infraops_fibaro_actuators_enabled", text)
        self.assertIn("infraops_fibaro_actuators_enabled 0", text)

    def test_auto_deploy_checklist_parity_helper(self):
        # Hermetic §16 gate: checklist decision is enforced (auto_deploy wires same helper).
        denied = deploy_readiness_checklist()
        self.assertEqual(denied["decision"], "NO_GO")
        self.assertTrue(denied.get("enforced_in_transaction"))

    def test_both_dns_contract_addresses(self):
        out = both_dns_health_contract(
            probe=lambda p: _probe(self.now, p),
            expected_record={"name": "canary.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now,
        )
        self.assertEqual(out["addresses"]["dns1"], "192.168.7.36")
        self.assertEqual(out["addresses"]["dns2"], "192.168.7.23")
        self.assertEqual(out["contract"], "both_dns_health_v1")


if __name__ == "__main__":
    unittest.main()
