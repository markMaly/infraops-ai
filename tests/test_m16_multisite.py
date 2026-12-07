"""F87–F92 foundations: site architecture, Malachov, remote agent, connectivity, incidents, DR."""
import tempfile
import unittest
from pathlib import Path

from resolver.site_architecture import (
    bind_resource,
    resolve_resource_selection,
    site_architecture_collect,
    site_architecture_enrollment,
    site_architecture_snapshot,
)
from resolver.malachov_integration import malachov_collect, malachov_enrollment, malachov_snapshot, project_malachov
from resolver.remote_site_agent import buffer_observations, remote_site_agent_collect, remote_site_agent_enrollment, remote_site_agent_snapshot
from resolver.cross_site_connectivity import classify_cross_site, cross_site_collect, cross_site_enrollment, cross_site_snapshot
from resolver.distributed_incidents import coordinate_incidents, distributed_incident_enrollment, distributed_incidents_collect, distributed_incidents_snapshot
from resolver.cross_site_dr import cross_site_dr_collect, cross_site_dr_enrollment, cross_site_dr_snapshot, evaluate_dr_readiness


SITES = [
    {"site_id": "bernolakovo", "display_name": "Bernolakovo", "role": "primary", "cidr_hints": ["192.168.7.0/24"]},
    {"site_id": "malachov", "display_name": "Malachov", "role": "secondary", "cidr_hints": ["192.168.1.0/24"]},
]


class SiteArchitectureTests(unittest.TestCase):
    def test_blocks_ambiguous_address_selection(self):
        site_architecture_enrollment(SITES)
        with self.assertRaises(ValueError):
            site_architecture_enrollment([SITES[0]])
        bound = bind_resource("bernolakovo", "device", "dns1", "192.168.7.36")
        self.assertEqual(bound["global_id"], "bernolakovo:device:dns1")
        result = resolve_resource_selection([
            {"site_id": "bernolakovo", "resource_kind": "device", "resource_id": "router", "address": "192.168.1.1"},
            {"site_id": "malachov", "resource_kind": "device", "resource_id": "router", "address": "192.168.1.1"},
        ])
        self.assertTrue(result["selection_blocked"])
        self.assertFalse(result["identical_addressing_assumed"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            site_architecture_collect(db, SITES, [
                {"site_id": "bernolakovo", "resource_kind": "device", "resource_id": "nuc"},
                {"site_id": "malachov", "resource_kind": "device", "resource_id": "asus"},
            ], 10)
            snap = site_architecture_snapshot(db, 10)
            self.assertEqual({s["site_id"] for s in snap["sites"]}, {"bernolakovo", "malachov"})


class MalachovIntegrationTests(unittest.TestCase):
    def test_intersite_loss_does_not_fail_entire_site(self):
        spec = malachov_enrollment([
            {"device": "asus1", "kind": "asus_router", "management_path": "remote_tunnel", "local_services": ["lan"]},
        ])[0]
        projected = project_malachov(spec, {"management_reachable": False}, intersite_up=False)
        self.assertEqual(projected["status"], "management_unreachable")
        self.assertFalse(projected["classify_entire_site_failed"])
        self.assertFalse(projected["device_failed"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            malachov_collect(db, [spec], [{"device": "asus1", "management_reachable": False}], intersite_up=False, now=20)
            self.assertFalse(malachov_snapshot(db, 20)["classify_entire_site_failed"])


class RemoteSiteAgentTests(unittest.TestCase):
    def test_never_auto_replays_writes(self):
        agent = remote_site_agent_enrollment([
            {"agent_id": "malachov-agent", "site_id": "malachov", "write_authority_enrolled": False},
        ])[0]
        result = buffer_observations(
            agent,
            [{"kind": "observation", "payload": {"ok": True}}, {"kind": "infrastructure_write", "payload": {}}],
            connectivity_up=False,
        )
        self.assertFalse(result["automatic_write_replay"])
        self.assertEqual(len(result["rejected_writes"]), 1)
        self.assertEqual(len(result["buffered"]), 1)
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            remote_site_agent_collect(db, [agent], {"malachov-agent": [{"kind": "health", "payload": {}}]}, {"malachov-agent": False}, 30)
            self.assertFalse(remote_site_agent_snapshot(db, 30)["automatic_write_replay"])


class CrossSiteConnectivityTests(unittest.TestCase):
    def test_classifies_tunnel_vs_internet(self):
        path = cross_site_enrollment([{
            "path_id": "bn-ml",
            "local_site": "bernolakovo",
            "remote_site": "malachov",
            "probes": ["reachability", "vpn", "dns"],
        }])[0]
        tunnel = classify_cross_site(
            path,
            {"reachability": False, "vpn_ok": False, "internet_ok": True},
            {"internet_ok": True, "agent_ok": True, "router_ok": True},
        )
        self.assertEqual(tunnel["failure_kind"], "tunnel_failure")
        remote_net = classify_cross_site(
            path,
            {"reachability": False, "vpn_ok": True, "internet_ok": True},
            {"internet_ok": False, "agent_ok": True, "router_ok": True},
        )
        self.assertEqual(remote_net["failure_kind"], "remote_internet_failure")
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            cross_site_collect(db, [path], {"reachability": True, "internet_ok": True}, {"internet_ok": True, "agent_ok": True}, 40)
            self.assertEqual(cross_site_snapshot(db, 40)["paths"][0]["path_id"], "bn-ml")


class DistributedIncidentTests(unittest.TestCase):
    def test_groups_only_with_shared_dependency_evidence(self):
        enrollment = distributed_incident_enrollment([
            {"incident_id": "i1", "site_id": "bernolakovo", "resource_id": "dns", "scope": "global", "depends_on": ["cloudflare"]},
            {"incident_id": "i2", "site_id": "malachov", "resource_id": "dns", "scope": "global", "depends_on": ["cloudflare"]},
            {"incident_id": "i3", "site_id": "malachov", "resource_id": "hue", "scope": "local", "depends_on": []},
        ])
        result = coordinate_incidents(enrollment, {"shared_causes": [{"dependency": "cloudflare", "kind": "dns_outage","verified":True,"observed":50}]},now=50)
        self.assertEqual(len(result["groups"]), 1)
        self.assertEqual(len(result["groups"][0]["incidents"]), 2)
        self.assertEqual(len(result["local_incidents"]), 1)
        self.assertFalse(result["conflicting_cross_site_recovery"])
        self.assertTrue(result["globally_unique_ids"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            distributed_incidents_collect(db, enrollment, {"shared_causes": [{"dependency": "cloudflare", "kind": "dns_outage","verified":True,"observed":50}]}, 50)
            snap = distributed_incidents_snapshot(db, 50)
            self.assertEqual(len(snap["groups"]), 1)


class CrossSiteDrTests(unittest.TestCase):
    def test_no_capacity_assumption_and_failover_disabled(self):
        plan = cross_site_dr_enrollment([{
            "plan_id": "dr1",
            "primary_site": "bernolakovo",
            "secondary_site": "malachov",
            "capabilities": {
                "encrypted_config_backups": True,
                "operational_db_backups": True,
                "recovery_manifests": False,
                "remote_monitoring": True,
                "independent_management": True,
                "emergency_dns": False,
                "lightweight_control_plane": False,
            },
        }])[0]
        result = evaluate_dr_readiness(plan, {}, [{"name": "restore_dry_run", "isolated": True, "passed": True}])
        self.assertFalse(result["capacity_assumed"])
        self.assertFalse(result["secondary_capacity_sufficient"])
        self.assertFalse(result["failover_enabled"])
        self.assertTrue(result["restoration_planning_only"])
        with self.assertRaises(ValueError):
            evaluate_dr_readiness(plan, {}, [{"name": "live", "isolated": False, "passed": True}])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            cross_site_dr_collect(db, [plan], {"secondary_capacity_sufficient": False}, [{"name": "restore_dry_run", "isolated": True, "passed": False}], 60)
            snap = cross_site_dr_snapshot(db, 60)
            self.assertFalse(snap["failover_enabled"])
            self.assertFalse(snap["capacity_assumed"])
