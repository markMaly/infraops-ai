"""Phase XXIX — worker-integrated adapters + WAN/Technitium guard hardening."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from resolver.adapter_priority import (
    enroll_wan_mutation_path,
    technitium_acquire_redundancy_lock,
    technitium_redundancy_guard,
    wan_mutation_guard,
)
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.phase24_runtime_integration import continuous_worker_mode1_schedule
from resolver.phase29_worker_adapters import (
    WORKER_ADAPTER_ORDER,
    continuous_worker_adapter_tick,
    discover_adapter_capability,
    phase29_adapter_snapshot,
    run_adapter_diagnostics,
)
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


class Phase29Audits(unittest.TestCase):
    def setUp(self):
        self.now = time.time()
        self.tmp = tempfile.mkdtemp()
        self.enroll_db = str(Path(self.tmp) / "enroll.sqlite")

    def _wan(self, pid, family, status="healthy", **extra):
        row = {
            "id": pid,
            "family": family,
            "status": status,
            "observed": self.now,
            "management_ok": True,
            "management_source": "independent_probe",
            "reachability_ok": True,
        }
        row.update(extra)
        return row

    def _seed(self, *paths, op="disable_path", device_id="ccr"):
        for p in paths:
            enroll_wan_mutation_path(
                self.enroll_db,
                path_id=p["id"],
                family=p["family"],
                device_id=device_id,
                operation=op,
                release_commit_sha="a" * 40,
                now=self.now,
            )

    def _guard(self, paths, target, **extra):
        self._seed(*[p for p in paths if isinstance(p, dict) and p.get("family")])
        base = {
            "paths": paths,
            "target_path": target,
            "contract": {"operation": "disable_path"},
            "inventory": [p for p in paths if isinstance(p, dict) and p.get("id")],
            "enrollment_database": self.enroll_db,
            "device_id": "ccr",
            "resource_id": target if target in {p.get("id") for p in paths if isinstance(p, dict)} else (paths[0].get("id") if paths and isinstance(paths[0], dict) else target),
            "release_commit_sha": "a" * 40,
            "dispatch": "d" * 32,
            "fence_token": 1,
            "now": self.now,
        }
        base.update(extra)
        if "contract" in extra:
            base["contract"] = extra["contract"]
        return wan_mutation_guard(**base)

    def test_wan_unknown_target_and_empty_healthy_denied(self):
        paths = [self._wan("starlink", "starlink"), self._wan("teltonika", "teltonika")]
        self._seed(*paths)
        # Target in inventory but absent from path evidence.
        unknown_target = wan_mutation_guard(
            paths=paths,
            target_path="missing",
            contract={"operation": "disable_path"},
            inventory=paths + [self._wan("missing", "starlink")],
            enrollment_database=self.enroll_db,
            device_id="ccr",
            resource_id="starlink",
            release_commit_sha="a" * 40,
            dispatch="d" * 32,
            fence_token=1,
            now=self.now,
        )
        self.assertFalse(unknown_target["allowed"])
        self.assertEqual(unknown_target["reason"], "wan_enrollment_target_mismatch")
        empty = self._guard(
            [
                self._wan("starlink", "starlink", status="down"),
                self._wan("teltonika", "teltonika", status="down"),
            ],
            "starlink",
            resource_id="starlink",
        )
        self.assertEqual(empty["reason"], "wan_healthy_inventory_empty")

    def test_wan_family_not_text_derived_and_caller_disruptive_insufficient(self):
        # Bare disruptive without enrolled operation (before enrollment gate).
        bare = wan_mutation_guard(
            paths=[self._wan("starlink", "starlink"), self._wan("teltonika", "teltonika")],
            target_path="starlink",
            contract={"disruptive": True},
        )
        self.assertEqual(bare["reason"], "wan_contract_operation_required")
        # Missing enrollment is mandatory deny.
        no_enroll = wan_mutation_guard(
            paths=[self._wan("starlink", "starlink")],
            target_path="starlink",
            contract={"operation": "disable_path"},
            inventory=[self._wan("starlink", "starlink")],
        )
        self.assertEqual(no_enroll["reason"], "wan_enrollment_required")

    def test_wan_conflicting_observations_and_weak_management(self):
        conflict = self._guard(
            [
                self._wan("starlink", "starlink", status="healthy"),
                self._wan("starlink", "starlink", status="down"),
                self._wan("teltonika", "teltonika"),
            ],
            "starlink",
            resource_id="starlink",
        )
        self.assertEqual(conflict["reason"], "conflicting_path_observations")
        weak = self._guard(
            [
                self._wan("starlink", "starlink", management_ok=False),
                self._wan("teltonika", "teltonika"),
            ],
            "starlink",
            resource_id="starlink",
        )
        self.assertEqual(weak["reason"], "wan_management_or_reachability_unproven")
        self.assertEqual(
            wan_mutation_guard(
                paths="bad",
                target_path="starlink",
                contract={"operation": "disable_path"},
            )["reason"],
            "invalid_wan_guard_input",
        )
        # Invalid path evidence still requires enrollment+inventory first.
        bad_path = self._guard(["bad"], "starlink", inventory=[self._wan("starlink", "starlink")], resource_id="starlink")
        self.assertEqual(bad_path["reason"], "invalid_path_evidence")
        stale = self._guard(
            [
                self._wan("starlink", "starlink", observed=self.now - 9999),
                self._wan("teltonika", "teltonika"),
            ],
            "starlink",
            resource_id="starlink",
        )
        self.assertEqual(stale["reason"], "wan_path_evidence_stale_or_missing")
        mismatch = self._guard(
            [self._wan("starlink", "starlink"), self._wan("teltonika", "teltonika")],
            "starlink",
            resource_id="starlink",
            contract={"operation": "disable_path", "redundancy_group": "a"},
            redundancy_group="b",
        )
        self.assertEqual(mismatch["reason"], "wan_redundancy_group_mismatch")
        dual_miss = self._guard(
            [
                self._wan("starlink", "starlink"),
                self._wan("starlink-b", "starlink"),
            ],
            "starlink",
            resource_id="starlink",
            contract={"operation": "disable_path", "require_dual_path": True},
        )
        self.assertEqual(dual_miss["reason"], "dual_path_fresh_evidence_required")

    def test_technitium_durable_lock_and_zone_wipe(self):
        tmp = tempfile.mkdtemp()
        database = str(Path(tmp) / "t.sqlite")
        dispatch_a = "a" * 40
        dispatch_b = "b" * 40

        from unittest.mock import patch

        def guard(**kwargs):
            # Simulate a future accepted contract solely for lock/probe tests.
            if kwargs.get("database"):
                kwargs.update(enrollment_database=database, device_id=kwargs["requested_peer"],
                              resource_id="systemd:technitium.service", release_commit_sha="a" * 40,
                              emergency_stop_probe=lambda: False)
            with patch("resolver.enrollment_lifecycle.computed_contract_digest", return_value="b" * 64), patch("resolver.enrollment_lifecycle.require_execution_enrollment", return_value={"allowed": True}):
                return technitium_redundancy_guard(**kwargs)

        def probe(_peer):
            return {"udp_ok": True, "tcp_ok": True, "peer_healthy": True,
                    "identity": ".23" if _peer == "dns2" else ".36",
                    "address": "192.168.7.23" if _peer == "dns2" else "192.168.7.36",
                    "observed": self.now if _peer == "dns2" else self.now + 120,
                    "topology_generation": 1, "verifier_id": "lab",
                    "name": "canary.lab.", "observed_a": "10.0.0.1",
                    "udp_answer_a": "10.0.0.1", "tcp_answer_a": "10.0.0.1"}

        wipe = guard(
            database=database,
            requested_peer="dns1",
            action="zone_wipe",
            dispatch=dispatch_a,
            fence_token=1,
            independent_peer_probe=probe,
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=1,
        )
        self.assertEqual(wipe["reason"], "technitium_zone_wipe_forbidden")
        self.assertEqual(
            guard(
                database=database,
                requested_peer="dns1",
                action="observe",
                dispatch=dispatch_a,
                fence_token=1,
                independent_peer_probe=probe,
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            )["reason"],
            "technitium_action_not_contracted",
        )
        self.assertEqual(
            technitium_acquire_redundancy_lock(
                database, peer="dns9", dispatch=dispatch_a, fence_token=1
            )["reason"],
            "technitium_peer_invalid",
        )
        self.assertEqual(
            guard(
                requested_peer="dns1",
                action="restart",
            )["reason"],
            "technitium_enrollment_required",
        )

        def boom(_peer):
            raise RuntimeError("probe down")

        self.assertEqual(
            guard(
                database=database,
                requested_peer="dns1",
                action="restart",
                dispatch=dispatch_a,
                fence_token=1,
                independent_peer_probe=boom,
            )["reason"],
            "technitium_peer_probe_failed",
        )
        self.assertEqual(
            guard(
                database=database,
                requested_peer="dns1",
                action="restart",
                dispatch=dispatch_a,
                fence_token=1,
                independent_peer_probe=lambda _p: "bad",
            )["reason"],
            "technitium_peer_probe_invalid",
        )

        first = guard(
            database=database,
            requested_peer="dns1",
            action="restart",
            dispatch=dispatch_a,
            fence_token=1,
            independent_peer_probe=probe,
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now,
        )
        self.assertTrue(first["allowed"], first)
        concurrent = guard(
            database=database,
            requested_peer="dns2",
            action="restart",
            dispatch=dispatch_b,
            fence_token=4,
            independent_peer_probe=probe,
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now + 1,
        )
        self.assertEqual(concurrent["reason"], "technitium_redundancy_lock_held")
        # Same dispatch may renew.
        renew = technitium_acquire_redundancy_lock(
            database,
            peer="dns1",
            dispatch=dispatch_a,
            fence_token=1,
            now=self.now + 2,
        )
        self.assertTrue(renew["acquired"])
        # Expired lock releases for peer.
        after = guard(
            database=database,
            requested_peer="dns2",
            action="restart",
            dispatch=dispatch_b,
            fence_token=5,
            independent_peer_probe=probe,
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now + 120,
        )
        self.assertTrue(after["allowed"], after)

    def test_worker_adapters_capability_and_diagnostics(self):
        self.assertIn("ccr2004", WORKER_ADAPTER_ORDER)
        self.assertIn("homebridge", WORKER_ADAPTER_ORDER)
        self.assertIn("cloudflare_tunnel", WORKER_ADAPTER_ORDER)
        self.assertIn("fibaro", WORKER_ADAPTER_ORDER)
        self.assertIn("malachov", WORKER_ADAPTER_ORDER)
        self.assertEqual(discover_adapter_capability("nope")["status"], "Unsupported")
        self.assertEqual(discover_adapter_capability("plex", {})["status"], "Not configured")
        self.assertEqual(
            discover_adapter_capability("plex", {"configured": False})["status"],
            "Not configured",
        )
        self.assertEqual(
            discover_adapter_capability(
                "qnap",
                {
                    "resource_id": "qnap-1",
                    "device_id": "nas",
                    "auth_ok": False,
                    "reachable": True,
                },
            )["status"],
            "Auth failed",
        )
        ccr = run_adapter_diagnostics("ccr2004", {"request_reboot": True, "identity": "main"})
        self.assertEqual(ccr["deny_reason"], "ccr_default_reboot_forbidden")
        plex = run_adapter_diagnostics("plex", {"request_db_wipe": True, "gpu": "NVIDIA T1000"})
        self.assertEqual(plex["deny_reason"], "plex_db_wipe_forbidden")
        self.assertTrue(plex["nvidia_t1000_discovered"])
        tech = run_adapter_diagnostics("technitium", {"root_cause_layer": "switch"})
        self.assertTrue(tech["restart_blocked_for_upstream_root_cause"])
        qnap = run_adapter_diagnostics("qnap", {"request_destructive_storage": True})
        self.assertEqual(qnap["deny_reason"], "qnap_destructive_storage_forbidden")

    def test_continuous_worker_mode1_e2e_with_guards(self):
        tmp = tempfile.mkdtemp()
        database = str(Path(tmp) / "w.sqlite")
        cases = [
            {"id": "c-wan", "device": "wan-core", "phase": "ready", "adapter": "starlink", "next_at": 1},
            {"id": "c-dns", "device": "dns1", "phase": "ready", "adapter": "technitium", "next_at": 2},
        ]
        topo = {
            "wan-core": {"level": "P0", "rank": 0},
            "dns1": {"level": "P3", "rank": 3},
        }

        def probe(_peer):
            return {"udp_ok": True, "tcp_ok": True, "peer_healthy": True,
                    "identity": ".23" if _peer == "dns2" else ".36",
                    "address": "192.168.7.23" if _peer == "dns2" else "192.168.7.36",
                    "observed": self.now if _peer == "dns2" else self.now + 120,
                    "topology_generation": 1, "verifier_id": "lab",
                    "name": "canary.lab.", "observed_a": "10.0.0.1",
                    "udp_answer_a": "10.0.0.1", "tcp_answer_a": "10.0.0.1"}

        wan_paths = [self._wan("starlink", "starlink"), self._wan("teltonika", "teltonika")]
        self._seed(*wan_paths)
        enroll_db = self.enroll_db
        lock_db = str(Path(tmp) / "wanlock.sqlite")
        tick = continuous_worker_adapter_tick(
            cases=cases,
            topology_by_device=topo,
            wan_paths=wan_paths,
            wan_target="starlink",
            wan_contract={"operation": "disable_path", "require_dual_path": True},
            wan_admission_kwargs={
                "inventory": wan_paths,
                "enrollment_database": enroll_db,
                "device_id": "ccr",
                "resource_id": "starlink",
                "release_commit_sha": "a" * 40,
                "dispatch": "d" * 32,
                "fence_token": 9,
                "lock_database": lock_db,
            },
            technitium={
                "database": database,
                "requested_peer": "dns1",
                "action": "restart",
                "dispatch": "d" * 32,
                "fence_token": 9,
                "independent_peer_probe": probe,
                "expected_record": {"name": "canary.lab.", "expected_a": "10.0.0.1"},
                "topology_generation": 1,
            },
            adapter_configs={
                "ccr2004": {"configured": True, "auth_ok": True, "reachable": True},
                "starlink": {"configured": True, "auth_ok": True, "reachable": True},
                "malachov": {"configured": True, "monitor_only": True},
            },
            now=self.now,
        )
        self.assertFalse(tick["authorize_mutation"])
        self.assertTrue(tick["production_registries_empty"])
        self.assertEqual(tick["schedule"]["next"]["id"], "c-wan")
        self.assertTrue(tick["wan_admission"]["allowed"], tick["wan_admission"])
        self.assertFalse(tick["technitium_admission"]["allowed"])
        self.assertEqual(tick["technitium_admission"]["reason"], "technitium_enrollment_required")
        self.assertTrue(tick["mode1"]["planning"])
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

        single = [self._wan("starlink", "starlink")]
        self._seed(*single)
        integrated = continuous_worker_mode1_schedule(
            cases=cases,
            topology_by_device=topo,
            integrate_adapters=True,
            wan_paths=single,
            wan_target="starlink",
            wan_contract={"operation": "disable_path"},
            now=self.now,
        )
        # Without admission kwargs, enrollment is required → deny.
        self.assertEqual(integrated.get("phase"), 31)
        self.assertEqual(integrated["wan_admission"]["reason"], "wan_enrollment_required")
        snap = phase29_adapter_snapshot()
        self.assertEqual(snap["phase"], 31)
        self.assertTrue(snap.get("worker_integrated_requires_engine_handoff"))
        self.assertFalse(snap["worker_integrated"])


if __name__ == "__main__":
    unittest.main()
