"""Phase XXVIII audits — topology levels, effective priority, zero-touch stop/deploy."""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_TESTS = Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from resolver.adapter_priority import (  # noqa: E402
    ADAPTER_PRIORITY,
    SERVICE_SECONDARY_ORDER,
    adapter_priority_snapshot,
    classify_topology_level,
    compute_effective_priority,
    discover_topology_edge,
    enroll_wan_mutation_path,
    inherit_hosting_tech,
    persist_topology_history,
    recalc_after_switch_move,
    schedule_by_topology_priority,
    secondary_service_rank,
    technitium_dual_disruptive_guard,
    technitium_redundancy_guard,
    validate_topology_evidence,
    wan_mutation_guard,
)
from resolver import phase24_runtime_integration as p24  # noqa: E402
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS  # noqa: E402
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS  # noqa: E402
from scripts import zero_touch_deploy as ztd  # noqa: E402


class Phase28AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p28-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.now = time.time()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_aud001_exhaustive_p0_p6_mapping(self):
        now = self.now
        # Trusted main router / WAN → P0
        p0 = classify_topology_level(
            trusted_main_router=True,
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(p0["intrinsic_priority"], "P0")
        wan = classify_topology_level(
            role="wan",
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(wan["intrinsic_priority"], "P0")
        # Priority switch → P1
        p1 = classify_topology_level(
            identity="CRS328 PRIORITY",
            is_switch=True,
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(p1["intrinsic_priority"], "P1")
        # Device on P1 → P2
        p2 = classify_topology_level(
            device_id="host1",
            parent_level="P1",
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(p2["intrinsic_priority"], "P2")
        # Service on P2 → P3
        p3 = classify_topology_level(
            device_id="svc1",
            parent_level="P2",
            is_service=True,
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(p3["intrinsic_priority"], "P3")
        # Non-priority switch → P4
        p4 = classify_topology_level(
            identity="CRS310 NONPRIORITY",
            is_switch=True,
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(p4["intrinsic_priority"], "P4")
        # AUD-001: device under P4 → P5 (not P4)
        p5 = classify_topology_level(
            device_id="cam1",
            parent_level="P4",
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(p5["intrinsic_priority"], "P5")
        # AUD-001: service under P5 → P6 (not P5)
        p6 = classify_topology_level(
            device_id="app1",
            parent_level="P5",
            is_service=True,
            confidence=0.9,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(p6["intrinsic_priority"], "P6")
        unknown = classify_topology_level(
            confidence=0.1,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(unknown["intrinsic_priority"], "UNKNOWN")

    def test_aud002_trusted_main_router_not_hostname(self):
        now = self.now
        fake = classify_topology_level(
            device_id="lab-ccr2004-impostor",
            identity="CCR2004-FAKE",
            confidence=0.99,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertNotEqual(fake["intrinsic_priority"], "P0")
        self.assertEqual(fake["reason"], "untrusted_ccr_hostname")
        switch_named = classify_topology_level(
            device_id="ccr2004-switch",
            is_switch=True,
            trusted_main_router=True,
            confidence=0.99,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertNotEqual(switch_named["intrinsic_priority"], "P0")
        renamed = classify_topology_level(
            device_id="edge-core-01",
            inventory_role="trusted_main_router",
            confidence=0.99,
            observed=now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(renamed["intrinsic_priority"], "P0")

    def test_aud003_004_scheduler_deps_and_effective_priority(self):
        # P4 switch blocking P1 recovery: recover P4 dependency first via deps/root-cause.
        cases = [
            {
                "id": "p1-case",
                "device": "sw-priority",
                "phase": "ready",
                "next_at": 1,
                "severity": "high",
                "grafana": "firing",
                "started": self.now - 10,
                "generation": 1,
            },
            {
                "id": "p4-case",
                "device": "sw-access",
                "phase": "ready",
                "next_at": 2,
                "severity": "medium",
                "grafana": "firing",
                "started": self.now - 20,
                "generation": 1,
            },
            {
                "id": "plex-case",
                "device": "plex",
                "phase": "ready",
                "next_at": 3,
                "severity": "low",
                "adapter_id": "plex",
                "grafana": "firing",
                "started": self.now - 5,
                "generation": 1,
            },
            {
                "id": "qnap-case",
                "device": "qnap",
                "phase": "ready",
                "next_at": 4,
                "severity": "low",
                "adapter_id": "qnap",
                "grafana": "firing",
                "started": self.now - 15,
                "generation": 1,
            },
        ]
        # Access switch is upstream of priority switch in this storm scenario.
        deps = {"sw-priority": ["sw-access"], "plex": ["qnap"]}
        topo = {
            "sw-priority": classify_topology_level(
                identity="SW PRIORITY",
                is_switch=True,
                confidence=0.9,
                observed=self.now,
                generation=1,
                source="inventory",
                blocking_dependencies=["sw-access"],
            ),
            "sw-access": classify_topology_level(
                identity="SW NONPRIORITY",
                is_switch=True,
                confidence=0.9,
                observed=self.now,
                generation=1,
                source="inventory",
            ),
            "plex": {"intrinsic_priority": "P5", "effective_recovery_priority": "P5", "rank": 5, "effective_rank": 5},
            "qnap": {"intrinsic_priority": "P5", "effective_recovery_priority": "P5", "rank": 5, "effective_rank": 5},
        }
        self.assertTrue(topo["sw-priority"]["elevated_urgency"])
        self.assertEqual(topo["sw-priority"]["intrinsic_priority"], "P1")
        self.assertEqual(topo["sw-priority"]["effective_recovery_priority"], "P1")
        ordered = schedule_by_topology_priority(cases, topology_by_device=topo, dependencies=deps)
        ids = [c["id"] for c in ordered]
        # Dependency: p4-case (upstream) before p1-case; qnap before plex.
        self.assertLess(ids.index("p4-case"), ids.index("p1-case"))
        self.assertLess(ids.index("qnap-case"), ids.index("plex-case"))

        cleared = compute_effective_priority(
            intrinsic_priority="P5",
            blocking_dependencies=[],
            topology_generation=2,
        )
        self.assertFalse(cleared["elevated_urgency"])
        self.assertEqual(cleared["effective_recovery_priority"], "P5")

        # Unknown upstream blocks mutation.
        topo_unknown = {
            "app": {"intrinsic_priority": "P3", "effective_recovery_priority": "P3", "rank": 3, "effective_rank": 3},
            "up": {"intrinsic_priority": "UNKNOWN", "effective_recovery_priority": "UNKNOWN", "rank": 7, "effective_rank": 7},
        }
        blocked = schedule_by_topology_priority(
            [{"id": "a", "device": "app", "phase": "ready", "next_at": 1, "grafana": "firing", "started": self.now, "generation": 1}],
            topology_by_device=topo_unknown,
            dependencies={"app": ["up"]},
        )
        self.assertTrue(blocked[0]["unknown_upstream_blocks_mutation"])
        self.assertFalse(blocked[0].get("mutation_allowed", True))

        # Cycle-safe: invalid deps do not crash.
        cyclic = schedule_by_topology_priority(
            [{"id": "x", "device": "a", "phase": "ready", "next_at": 1, "grafana": "firing", "started": self.now, "generation": 1}],
            dependencies={"a": ["b"], "b": ["a"]},
            topology_by_device={"a": {"level": "P3", "rank": 3}},
        )
        self.assertEqual(len(cyclic), 1)

    def test_topology_evidence_and_move_recalc(self):
        ok, reason = validate_topology_evidence(
            confidence=0.5,
            observed=self.now,
            generation=1,
            source="routeros_neighbors",
            now=self.now,
        )
        self.assertTrue(ok)
        bad, reason = validate_topology_evidence(
            confidence=1.5,
            observed=self.now,
            generation=1,
            source="x",
            now=self.now,
        )
        self.assertFalse(bad)
        fdb_bad, _ = validate_topology_evidence(
            confidence=0.2,
            observed=self.now,
            generation=1,
            source="routeros_fdb",
            attach="direct",
            kind="fdb",
            now=self.now,
        )
        self.assertFalse(fdb_bad)
        # PRIORITY name must not inflate confidence.
        marked = classify_topology_level(
            identity="SW PRIORITY",
            is_switch=True,
            confidence=0.55,
            observed=self.now,
            generation=1,
            source="inventory",
        )
        self.assertEqual(marked["confidence"], 0.55)
        edge = discover_topology_edge(
            local_device="sw1",
            peer="host",
            protocol="lldp",
            kind="neighbors",
            observed=self.now,
            generation=1,
        )
        self.assertTrue(edge["evidence_ok"])
        move = recalc_after_switch_move(
            device_id="cam1",
            old_parent_level="P1",
            new_parent_level="P4",
            generation=3,
            observed=self.now,
        )
        self.assertEqual(move["before"]["intrinsic_priority"], "P2")
        self.assertEqual(move["after"]["intrinsic_priority"], "P5")
        self.assertTrue(move["changed"])
        db = self.base / "topo.sqlite"
        db.touch()
        os.chmod(db, 0o600)
        persist_topology_history(str(db), device_id="cam1", classification=move["after"])
        with sqlite3.connect(db) as conn:
            n = conn.execute("SELECT COUNT(*) FROM topology_priority_history").fetchone()[0]
        self.assertEqual(n, 1)

    def test_aud005_emergency_stop_tri_state(self):
        self.assertEqual(ztd.interpret_emergency_stop(False)["state"], "clear")
        self.assertEqual(ztd.interpret_emergency_stop(True)["state"], "active")
        self.assertEqual(ztd.interpret_emergency_stop(None)["state"], "unknown")
        self.assertEqual(ztd.interpret_emergency_stop("nope")["state"], "unknown")
        self.assertTrue(ztd.probe_emergency_stop(None)["blocks_mutation"])
        self.assertTrue(ztd.probe_emergency_stop(lambda: (_ for _ in ()).throw(RuntimeError("x")))["blocks_mutation"])
        self.assertTrue(ztd.probe_emergency_stop(lambda: "weird")["blocks_mutation"])
        auth = {
            "authorized": True,
            "scope": "software_install_only",
            "physical_writes": False,
        }
        sha = "a" * 40
        for stop in (None, True, "x"):
            gates = ztd.evaluate_in_transaction_gates(
                signature_ok=True,
                authorization=auth,
                candidate_sha=sha,
                authorized_sha=sha,
                emergency_stop=ztd.interpret_emergency_stop(stop),
                readiness_decision="GO",
            )
            self.assertEqual(gates["decision"], "NO_GO")
        clear = ztd.evaluate_in_transaction_gates(
            signature_ok=True,
            authorization=auth,
            candidate_sha=sha,
            authorized_sha=sha,
            emergency_stop=ztd.interpret_emergency_stop(False),
            readiness_decision="GO",
        )
        self.assertEqual(clear["decision"], "GO")

    def test_aud006_wan_contract_fresh_dual_path(self):
        now = self.now
        enroll_db = str(self.base / "wan-enroll.sqlite")
        lock_db = str(self.base / "wan-lock.sqlite")

        def _path(pid, family, status="healthy", **extra):
            row = {
                "id": pid,
                "family": family,
                "status": status,
                "observed": now,
                "management_ok": True,
                "management_source": "independent_probe",
                "reachability_ok": True,
            }
            row.update(extra)
            return row

        def _admit(paths, target, **kw):
            for p in paths:
                if isinstance(p, dict) and p.get("family"):
                    enroll_wan_mutation_path(
                        enroll_db,
                        path_id=p["id"],
                        family=p["family"],
                        device_id="ccr",
                        operation="disable_path",
                        release_commit_sha="a" * 40,
                        now=now,
                    )
            args = {
                "paths": paths,
                "target_path": target,
                "contract": {"disruptive": True, "operation": "disable_path"},
                "inventory": paths,
                "enrollment_database": enroll_db,
                "device_id": "ccr",
                "resource_id": target,
                "release_commit_sha": "a" * 40,
                "dispatch": "d" * 64,
                "fence_token": 1,
                "lock_database": lock_db,
                "now": now,
            }
            args.update(kw)
            return wan_mutation_guard(**args)

        # Heuristic action alone never authorizes.
        denied = wan_mutation_guard(
            paths=[_path("starlink", "starlink"), _path("teltonika", "teltonika")],
            target_path="starlink",
            action="disable",
        )
        self.assertFalse(denied["allowed"])
        # Duplicate ids do not count as two paths.
        dup = _admit(
            [_path("starlink", "starlink"), _path("starlink", "starlink")],
            "starlink",
        )
        self.assertEqual(dup["reason"], "last_healthy_wan_protected")
        unknown = _admit(
            [_path("starlink", "starlink", status="unknown")],
            "starlink",
        )
        self.assertEqual(unknown["reason"], "wan_path_unknown_not_safe")
        ok = _admit(
            [_path("starlink", "starlink"), _path("teltonika", "teltonika")],
            "starlink",
            contract={
                "disruptive": True,
                "operation": "disable_path",
                "require_dual_path": True,
            },
            fence_token=2,
            dispatch="e" * 64,
        )
        self.assertTrue(ok["allowed"])

    def test_aud007_technitium_redundancy_lock(self):
        import tempfile
        from unittest.mock import patch
        from pathlib import Path

        healthy = {"udp_ok": True, "tcp_ok": True, "peer_healthy": True}
        db = tempfile.mkdtemp()
        database = str(Path(db) / "tech.sqlite")
        dispatch_a = "a" * 64
        dispatch_b = "b" * 64

        def guard(**kwargs):
            # Simulated future registered contract, not production acceptance.
            if kwargs.get("database"):
                kwargs.update(enrollment_database=database, device_id=kwargs["requested_peer"],
                              resource_id="systemd:technitium.service", release_commit_sha="a" * 40,
                              emergency_stop_probe=lambda: False)
            with patch("resolver.enrollment_lifecycle.computed_contract_digest", return_value="b" * 64), \
                 patch("resolver.enrollment_lifecycle.require_execution_enrollment", return_value={"allowed": True}):
                return technitium_redundancy_guard(**kwargs)

        def probe_ok(_peer):
            return {**healthy, "identity": ".23" if _peer == "dns2" else ".36",
                    "address": "192.168.7.23" if _peer == "dns2" else "192.168.7.36",
                    "observed": self.now, "topology_generation": 1, "verifier_id": "lab",
                    "name": "canary.lab.", "observed_a": "10.0.0.1",
                    "udp_answer_a": "10.0.0.1", "tcp_answer_a": "10.0.0.1"}

        def probe_down(_peer):
            return {"udp_ok": False, "tcp_ok": False, "peer_healthy": False}

        ok = guard(
            database=database,
            requested_peer="dns1",
            action="start",
            dispatch=dispatch_a,
            fence_token=1,
            independent_peer_probe=probe_ok,
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now,
        )
        self.assertTrue(ok["allowed"], ok)
        locked = guard(
            database=database,
            requested_peer="dns2",
            action="start",
            dispatch=dispatch_b,
            fence_token=2,
            independent_peer_probe=probe_ok,
            expected_record={"name": "canary.lab.", "expected_a": "10.0.0.1"},
            topology_generation=1,
            now=self.now,
        )
        self.assertEqual(locked["reason"], "technitium_redundancy_lock_held")
        # Caller enrollment/lock shortcuts alone never authorize.
        rejected = guard(
            dns1=healthy,
            dns2=healthy,
            requested_peer="dns1",
            action="start",
            enrollment_ok=True,
            request_id="req-1",
        )
        self.assertEqual(rejected["reason"], "technitium_caller_admission_rejected")
        no_peer = guard(
            database=database,
            requested_peer="dns1",
            action="start",
            dispatch=dispatch_a,
            fence_token=1,
            independent_peer_probe=probe_down,
            now=self.now + 60,
        )
        self.assertEqual(no_peer["reason"], "technitium_healthy_peer_required")
        self.assertFalse(
            technitium_dual_disruptive_guard(dns1_action="start", dns2_action="stop")["allowed"]
        )

    def test_aud008_adapter_inventory_separate_secondary_order(self):
        snap = adapter_priority_snapshot()
        self.assertEqual(snap["phase"], 28)
        self.assertTrue(snap["adapter_inventory_separate_from_topology"])
        self.assertEqual(list(SERVICE_SECONDARY_ORDER)[:4], ["technitium", "zyxel", "grafana_prometheus", "qnap"])
        self.assertLess(secondary_service_rank("qnap"), secondary_service_rank("plex"))
        self.assertEqual(inherit_hosting_tech("docker", "systemd"), "systemd")
        self.assertEqual(inherit_hosting_tech("docker", None), "docker")
        self.assertEqual(list(ADAPTER_PRIORITY)[0], "systemd")
        for row in snap["adapters"]:
            self.assertIsNone(row.get("topology_default"))

    def test_aud009_zero_touch_stages_and_boolean_rollback_rejected(self):
        auth = {
            "authorized": True,
            "scope": "software_install_only",
            "physical_writes": False,
            "authorized_by": "op",
        }
        sha = "b" * 40
        state = self.base / "deploy.json"
        ok = ztd.run_zero_touch_deploy_transaction(
            signature_ok=True,
            authorization=auth,
            candidate_sha=sha,
            authorized_sha=sha,
            emergency_stop_probe=lambda: False,
            readiness_probe=lambda: "GO",
            backup=lambda: {"ok": True, "path": "bak"},
            quiesce=lambda: {"ok": True},
            migrate=lambda: {"ok": True},
            apply=lambda: {"ok": True, "version": "2.37"},
            health=lambda: {"ok": True, "identity": "match"},
            rollback=lambda meta: {"ok": True, "restored": True, "verified": True},
            state_path=state,
        )
        self.assertEqual(ok["status"], "deployed")
        self.assertIn("backup", ok["stages"])

        failed = ztd.run_zero_touch_deploy_transaction(
            signature_ok=True,
            authorization=auth,
            candidate_sha=sha,
            authorized_sha=sha,
            emergency_stop_probe=lambda: False,
            readiness_probe=lambda: "GO",
            backup=lambda: {"ok": True},
            migrate=lambda: {"ok": True},
            health=lambda: {"ok": True},
            apply=lambda: (_ for _ in ()).throw(RuntimeError("boom")),
            rollback=lambda meta: True,  # boolean must not count as success
            state_path=self.base / "fail.json",
        )
        self.assertEqual(failed["status"], "quarantined")
        self.assertFalse(failed["rolled_back"])
        self.assertEqual(failed["rollback"]["status"], "rollback_boolean_rejected")

        # Stop unknown mid-flight still preserves block/quarantine path.
        stops = iter([False, None])
        mid = ztd.run_zero_touch_deploy_transaction(
            signature_ok=True,
            authorization=auth,
            candidate_sha=sha,
            authorized_sha=sha,
            emergency_stop_probe=lambda: next(stops),
            readiness_probe=lambda: "GO",
            backup=lambda: {"ok": True},
            migrate=lambda: {"ok": True},
            health=lambda: {"ok": True},
            apply=lambda: {"ok": True},
            rollback=lambda meta: {"ok": True, "restored": True, "verified": True},
        )
        self.assertEqual(mid["status"], "quarantined")
        self.assertEqual(mid["emergency_stop"]["state"], "unknown")

    def test_mode1_continuous_worker_schedule(self):
        cases = [
            {"id": "1", "device": "a", "phase": "ready", "next_at": 2, "grafana": "firing", "started": self.now, "generation": 1},
            {"id": "2", "device": "b", "phase": "verifying", "next_at": 9, "grafana": "firing", "started": self.now, "generation": 1},
        ]
        topo = {
            "a": {"intrinsic_priority": "P3", "effective_recovery_priority": "P3", "rank": 3, "effective_rank": 3},
            "b": {"intrinsic_priority": "P1", "effective_recovery_priority": "P1", "rank": 1, "effective_rank": 1},
        }
        out = p24.continuous_worker_mode1_schedule(cases=cases, topology_by_device=topo)
        self.assertFalse(out["authorize_mutation"])
        self.assertTrue(out["mode1_required"])
        self.assertEqual(out["next"]["id"], "2")


if __name__ == "__main__":
    unittest.main()
