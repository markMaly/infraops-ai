"""Phase XXX — real collectors, authoritative WAN/DNS admission, worker engine handoff."""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from resolver.adapter_priority import technitium_redundancy_guard, wan_mutation_guard
from resolver.worker_adapters import (
    continuous_worker_adapter_tick,
    discover_adapter_capability,
    run_adapter_diagnostics,
)
from resolver.production_adapter_runtime import (
    collect_ccr2004,
    collect_technitium_peer,
    collect_wan_paths,
    continuous_worker_drive_accepted_recovery,
    parse_routeros_rest_bundle,
    run_real_adapter_collection,
)


class Phase30Audits(unittest.TestCase):
    def setUp(self):
        self.now = time.time()

    def test_aud001_capability_discovery_requires_evidence(self):
        self.assertEqual(discover_adapter_capability("ccr2004")["status"], "Not configured")
        self.assertEqual(discover_adapter_capability("ccr2004", {})["status"], "Not configured")
        partial = discover_adapter_capability(
            "ccr2004",
            {"resource_id": "r1", "device_id": "core", "auth_ok": True},
        )
        self.assertEqual(partial["status"], "Unknown")
        self.assertFalse(partial["recovery_capability"])
        self.assertTrue(partial["inventory_alone_insufficient"])
        ok = discover_adapter_capability(
            "systemd",
            {
                "resource_id": "unit-a",
                "device_id": "nuc",
                "trusted_identity": "nuc",
                "model": "host",
                "firmware": "1",
                "model_ok": True,
                "auth_ok": True,
                "reachable": True,
                "supported_operation": "start",
                "permissions_ok": True,
                "enrollment_active": True,
                "verified_recovery": True,
            },
        )
        self.assertEqual(ok["status"], "ok")
        self.assertTrue(ok["monitoring_capability"])
        self.assertTrue(ok["recovery_capability"])
        self.assertEqual(ok["verified_recovery_status"], "verified")

    def test_aud002_real_collectors_not_dict_wrappers(self):
        empty = run_adapter_diagnostics("ccr2004")
        self.assertEqual(empty["status"], "Not configured")
        parsed = parse_routeros_rest_bundle(
            {
                "system_identity": {"name": "main-ccr"},
                "system_resource": {"version": "7.16", "board-name": "CCR2004", "cpu-load": 12},
                "interfaces": [{"name": "ether1"}],
                "routes": [{"dst-address": "0.0.0.0/0"}],
                "multi_wan": {"preserved": True},
            }
        )
        self.assertEqual(parsed["identity"], "main-ccr")
        self.assertEqual(parsed["board"], "CCR2004")
        ccr = collect_ccr2004(
            transport=lambda: {
                "system_identity": {"name": "main-ccr"},
                "system_resource": {"version": "7.16", "board-name": "CCR2004"},
                "interfaces": [],
                "multi_wan": {"preserved": True},
            },
            enrollment=[
                {
                    "device": "main-ccr",
                    "role": "core_router",
                    "low_risk_ops": ["restore_dns_property"],
                    "physical_acceptance": False,
                }
            ],
            now=self.now,
        )
        self.assertEqual(ccr["status"], "ok")
        self.assertEqual(ccr["parsed"]["identity"], "main-ccr")
        self.assertTrue(ccr["default_reboot_forbidden"])

        tmp = tempfile.mkdtemp()
        database = str(Path(tmp) / "wan.sqlite")

        def reader(probe, now):
            return (1.0, now)

        enrollment = [
            {
                "id": "starlink",
                "family": "starlink",
                "expected_active": True,
                "probes": ["sl-a", "sl-b", "sl-c"],
                "dns_probe": "sl-dns",
                "management_probe": "sl-mgmt",
            },
            {
                "id": "teltonika",
                "family": "teltonika",
                "expected_active": True,
                "probes": ["tl-a", "tl-b", "tl-c"],
                "dns_probe": "tl-dns",
                "management_probe": "tl-mgmt",
            },
        ]
        wan = collect_wan_paths(
            database=database,
            enrollment=enrollment,
            reader=reader,
            management_reader=reader,
            now=self.now,
        )
        self.assertEqual(wan["collector"], "wan_health")
        self.assertEqual(len(wan["paths"]), 2)
        self.assertTrue(all(p.get("family") for p in wan["paths"]))

        peer = collect_technitium_peer(
            peer="dns2",
            probe=lambda _p: {
                "udp_ok": True,
                "tcp_ok": True,
                "peer_healthy": True,
                "address": "192.168.7.23",
                "name": "canary.lab.",
                "observed_a": "10.0.0.1",
                "identity": ".23", "observed": self.now, "topology_generation": 3,
                "verifier_id": "lab", "udp_answer_a": "10.0.0.1", "tcp_answer_a": "10.0.0.1",
            },
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=3,
            now=self.now,
        )
        self.assertEqual(peer["address"], "192.168.7.23")
        self.assertEqual(peer["identity"], ".23")
        self.assertEqual(peer["topology_generation"], 3)
        self.assertTrue(peer["peer_healthy"])

    def test_aud006_wan_enrollment_inventory_and_lock(self):
        from resolver.adapter_priority import enroll_wan_mutation_path

        tmp = tempfile.mkdtemp()
        lock_db = str(Path(tmp) / "wanlock.sqlite")
        enroll_db = str(Path(tmp) / "enroll.sqlite")
        paths = [
            {
                "id": "starlink",
                "family": "starlink",
                "status": "healthy",
                "observed": self.now,
                "management_ok": True,
                "management_source": "independent_probe",
                "reachability_ok": True,
            },
            {
                "id": "teltonika",
                "family": "teltonika",
                "status": "healthy",
                "observed": self.now,
                "management_ok": True,
                "management_source": "independent_probe",
                "reachability_ok": True,
            },
        ]
        denied = wan_mutation_guard(
            paths=paths,
            target_path="starlink",
            contract={"operation": "disable_path"},
            inventory=[{"id": "teltonika", "family": "teltonika"}],
            enrollment_database=enroll_db,
            device_id="ccr",
            resource_id="starlink",
            release_commit_sha="a" * 40,
        )
        self.assertEqual(denied["reason"], "wan_target_not_in_trusted_inventory")
        missing_enroll = wan_mutation_guard(
            paths=paths,
            target_path="starlink",
            contract={"operation": "disable_path"},
            inventory=paths,
            enrollment_database=enroll_db,
            device_id="ccr",
            resource_id="starlink",
            release_commit_sha="a" * 40,
        )
        self.assertEqual(missing_enroll["reason"], "wan_not_enrolled")
        for p in paths:
            enroll_wan_mutation_path(
                enroll_db,
                path_id=p["id"],
                family=p["family"],
                device_id="ccr",
                operation="disable_path",
                release_commit_sha="a" * 40,
                now=self.now,
            )
        ok = wan_mutation_guard(
            paths=paths,
            target_path="starlink",
            contract={"operation": "disable_path", "require_dual_path": True},
            inventory=paths,
            enrollment_database=enroll_db,
            device_id="ccr",
            resource_id="starlink",
            release_commit_sha="a" * 40,
            dispatch="d" * 64,
            fence_token=1,
            claim_id="claim-1",
            lock_database=lock_db,
            now=self.now,
        )
        self.assertTrue(ok["allowed"], ok)
        self.assertTrue(ok["lock"]["acquired"])
        held = wan_mutation_guard(
            paths=paths,
            target_path="teltonika",
            contract={"operation": "disable_path", "require_dual_path": True},
            inventory=paths,
            enrollment_database=enroll_db,
            device_id="ccr",
            resource_id="teltonika",
            release_commit_sha="a" * 40,
            dispatch="e" * 64,
            fence_token=2,
            claim_id="claim-2",
            lock_database=lock_db,
            now=self.now + 1,
        )
        self.assertEqual(held["reason"], "wan_redundancy_lock_held")

    def test_aud003_technitium_lock_before_peer_and_structured_evidence(self):
        tmp = tempfile.mkdtemp()
        database = str(Path(tmp) / "tech.sqlite")
        order = []

        def probe(peer):
            order.append(("probe", peer))
            return {
                "udp_ok": True,
                "tcp_ok": True,
                "peer_healthy": True,
                "address": "192.168.7.23",
                "name": "x.",
                "observed_a": "1.2.3.4",
                "identity": ".23", "observed": self.now, "topology_generation": 9,
                "verifier_id": "lab", "udp_answer_a": "1.2.3.4", "tcp_answer_a": "1.2.3.4",
            }

        # Monkey-patch acquire to record order relative to probe.
        import resolver.adapter_priority as ap
        from unittest.mock import patch

        real_acquire = ap.technitium_acquire_redundancy_lock

        def wrapped(*args, **kwargs):
            order.append(("lock", kwargs.get("peer")))
            return real_acquire(*args, **kwargs)

        ap.technitium_acquire_redundancy_lock = wrapped
        try:
            # Simulated future contract; this test proves ordering only.
            with patch("resolver.enrollment_lifecycle.computed_contract_digest", return_value="b" * 64), patch("resolver.enrollment_lifecycle.require_execution_enrollment", return_value={"allowed": True}):
                out = technitium_redundancy_guard(
                    database=database,
                    enrollment_database=database, device_id="dns1",
                    resource_id="systemd:technitium.service", release_commit_sha="a" * 40,
                    requested_peer="dns1",
                    action="start",
                    dispatch="f" * 64,
                    fence_token=7,
                    independent_peer_probe=probe,
                    expected_record={"name": "x.", "expected_a": "1.2.3.4"},
                    topology_generation=9,
                    emergency_stop_probe=lambda: False,
                    now=self.now,
                )
        finally:
            ap.technitium_acquire_redundancy_lock = real_acquire
        self.assertTrue(out["allowed"], out)
        self.assertEqual(order[0][0], "lock")
        self.assertEqual(order[1][0], "probe")
        self.assertEqual(out["peer_evidence"]["identity"], ".23")
        self.assertEqual(out["peer_evidence"]["topology_generation"], 9)

    def test_aud007_worker_engine_handoff_not_planner_authority(self):
        plan = {"authorize_mutation": True}
        blocked = continuous_worker_drive_accepted_recovery(
            plan=plan,
            adapter_id="systemd",
            transport=MagicMock(),
            dispatch="g" * 32,
            fence_token=1,
            fence_database="x",
            ledger_database="x",
            incident="i",
            generation=1,
            expected_owner="owner",
            enrollment_database="x",
            device_id="d",
            release_commit_sha="a" * 40,
            independent_verifier=lambda: True,
        )
        self.assertEqual(blocked["reason"], "planner_mutation_authority_forbidden")

        cases = [
            {"id": "c1", "device": "core", "phase": "ready", "adapter": "technitium", "next_at": 1},
        ]
        tick = continuous_worker_adapter_tick(
            cases=cases,
            topology_by_device={"core": {"level": "P0", "rank": 0}},
            collector_contexts={
                "ccr2004": {
                    "transport": lambda: {
                        "system_identity": {"name": "main"},
                        "system_resource": {"version": "7", "board-name": "CCR2004"},
                    },
                    "enrollment": [
                        {
                            "device": "main",
                            "role": "core_router",
                            "low_risk_ops": [],
                            "physical_acceptance": False,
                        }
                    ],
                }
            },
            now=self.now,
        )
        self.assertFalse(tick["authorize_mutation"])
        self.assertIn(tick["phase"], (34, 35, 36))
        self.assertEqual(tick["diagnostics"]["ccr2004"]["status"], "ok")
        self.assertFalse(tick["worker_integrated"])  # no execution handoff

        # Drive blocked without enrollment (engine path).
        transport = MagicMock()
        transport.contract_payload.return_value = {
            "target": "systemd-enrolled-start",
            "version": "v1",
            "operation": "start",
        }
        transport.resource_id.return_value = "unit-a"
        driven = continuous_worker_adapter_tick(
            cases=cases,
            topology_by_device={"core": {"level": "P0", "rank": 0}},
            execution={
                "drive": True,
                "adapter_id": "systemd",
                "transport": transport,
                "dispatch": "h" * 32,
                "fence_token": 1,
                "fence_database": str(Path(tempfile.mkdtemp()) / "fence.sqlite"),
                "ledger_database": str(Path(tempfile.mkdtemp()) / "ledger.sqlite"),
                "incident": "inc-1",
                "generation": 1,
                "expected_owner": "owner-1",
                "enrollment_database": str(Path(tempfile.mkdtemp()) / "enroll.sqlite"),
                "device_id": "nuc",
                "release_commit_sha": "b" * 40,
                "independent_verifier": lambda **kwargs: {"ok": True},
            },
            now=self.now,
        )
        self.assertIsNotNone(driven["execution"])
        self.assertEqual(driven["execution"].get("planner_authorize_mutation"), False)
        self.assertFalse(driven["worker_integrated"])
        self.assertEqual(driven["execution"]["status"], "blocked")
        self.assertEqual(driven["execution"]["reason"], "guarded_transport_binding_required")
        transport.contract_payload.assert_not_called()

    def test_real_collection_dispatch(self):
        out = run_real_adapter_collection("grafana_prometheus", {"probes": {"prometheus_up": True, "grafana_up": True}})
        self.assertNotEqual(out["status"], "ok")
        self.assertNotEqual(out["honesty_class"], "observed")
        self.assertEqual(run_real_adapter_collection("homebridge", {})["status"], "Not configured")


if __name__ == "__main__":
    unittest.main()
