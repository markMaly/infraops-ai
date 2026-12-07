"""F147–F152 MikroTik self-healing foundations."""
import unittest

from resolver.mikrotik_router_health import diagnose_router_health, mikrotik_router_health_enrollment
from resolver.mikrotik_port_recovery import evaluate_port_recovery, mikrotik_port_recovery_enrollment
from resolver.mikrotik_poe_recovery import evaluate_poe_recovery, mikrotik_poe_enrollment
from resolver.mikrotik_config_drift_recovery import evaluate_config_drift, mikrotik_config_drift_enrollment
from resolver.mikrotik_script_recovery import evaluate_scripts, mikrotik_script_enrollment
from resolver.mikrotik_management_path import gate_network_modification, mikrotik_management_path_enrollment


class RouterHealthTests(unittest.TestCase):
    def test_rejects_reboot_as_low_risk(self):
        with self.assertRaises(ValueError):
            mikrotik_router_health_enrollment([{
                "device": "ccr", "role": "core_router", "low_risk_ops": ["reboot"], "physical_acceptance": True,
            }])
        spec = mikrotik_router_health_enrollment([{
            "device": "ccr", "role": "core_router", "low_risk_ops": ["restore_dns_property"], "physical_acceptance": True,
        }])[0]
        result = diagnose_router_health(spec, {"cpu_percent": 95, "dns_misconfigured": True})
        self.assertFalse(result["generic_reboot_first"])
        self.assertFalse(result["automatic_reboot"])
        self.assertIn("restore_dns_property", result["recoverable_ops"])


class PortRecoveryTests(unittest.TestCase):
    def test_never_bounces_uplink_without_independent_path(self):
        enrollment = mikrotik_port_recovery_enrollment([{
            "instance": "crs1:ether1", "device": "crs1", "interface": "ether1",
            "expected_enabled": True, "role": "uplink",
        }])
        result = evaluate_port_recovery(enrollment[0], {"link_down": True}, independent_path=False)
        self.assertFalse(result["recovery_candidate"])
        self.assertFalse(result["automatic_recover"])
        self.assertFalse(result["automatic_write"])
        self.assertFalse(result["bounce_core_uplink"])
        access = mikrotik_port_recovery_enrollment([{
            "instance": "crs1:ether8", "device": "crs1", "interface": "ether8",
            "expected_enabled": True, "role": "access",
        }])[0]
        ok = evaluate_port_recovery(access, {"link_down": True})
        self.assertTrue(ok["recovery_candidate"])
        self.assertFalse(ok["automatic_recover"])
        self.assertFalse(ok["automatic_write"])
        hist = evaluate_port_recovery(access, {"crc_errors": 50})
        self.assertFalse(hist["recovery_candidate"])
        self.assertFalse(hist["automatic_recover"])
        self.assertEqual(hist["blocked_reason"], "historical_counters_only")


class PoeRecoveryTests(unittest.TestCase):
    def test_requires_mapping_and_blocks_unknown(self):
        spec = mikrotik_poe_enrollment([{
            "switch": "crs328", "port": "ether10", "endpoint": "ap1",
            "max_attempts": 2, "cooldown_seconds": 120, "redundant_group": "wifi",
        }])[0]
        denied = evaluate_poe_recovery(spec, {
            "endpoint_unreachable": True, "endpoint_mapped": False, "independent_app_ok": False, "now": 1000, "observed": 999,
        })
        self.assertFalse(denied["recovery_candidate"])
        self.assertFalse(denied["automatic_recover"])
        self.assertFalse(denied["power_cycle_unknown"])
        allowed = evaluate_poe_recovery(spec, {
            "endpoint_unreachable": True, "endpoint_mapped": True, "endpoint": "ap1",
            "independent_app_ok": False, "now": 1000, "observed": 999, "unknown_device": False,
        }, attempt_history=[], active_group_recoveries=[])
        self.assertTrue(allowed["recovery_candidate"])
        self.assertFalse(allowed["automatic_recover"])
        self.assertFalse(allowed["automatic_write"])
        blocked_group = evaluate_poe_recovery(spec, {
            "endpoint_unreachable": True, "endpoint_mapped": True, "endpoint": "ap1",
            "independent_app_ok": False, "now": 1000, "observed": 999,
        }, active_group_recoveries=["wifi"])
        self.assertFalse(blocked_group["recovery_candidate"])
        self.assertFalse(blocked_group["automatic_recover"])


class ConfigDriftTests(unittest.TestCase):
    def test_no_full_overwrite_and_high_impact_blocked(self):
        enrollment = mikrotik_config_drift_enrollment([
            {"device": "ccr", "property_id": "dns1", "kind": "dns", "reversible": True, "fenced": True, "accepted": True},
            {"device": "ccr", "property_id": "fw1", "kind": "firewall_rule", "reversible": True, "fenced": True, "accepted": True},
        ])
        result = evaluate_config_drift(
            enrollment,
            {"dns1": "8.8.8.8", "fw1": "drop"},
            {"dns1": "1.1.1.1", "fw1": "accept"},
        )
        self.assertFalse(result["full_config_overwrite"])
        self.assertTrue(any(r["property_id"] == "dns1" for r in result["repairs"]))
        self.assertTrue(any(b["property_id"] == "fw1" and b.get("requires_change_approval") for b in result["blocked"]))


class ScriptRecoveryTests(unittest.TestCase):
    def test_requires_review_and_blocks_ai_scripts(self):
        with self.assertRaises(ValueError):
            mikrotik_script_enrollment([{
                "device": "ccr", "script_id": "multiwan", "expected_enabled": True,
                "identity_hash": "a" * 64, "reviewed": False,
            }])
        enrollment = [{"device": "ccr", "script_id": "multiwan", "expected_enabled": True, "identity_hash": "a" * 64, "reviewed": True}]
        result = evaluate_scripts(enrollment, {"multiwan": {"disabled": True, "identity_hash": "a" * 64}})
        self.assertFalse(result["ai_generated_script_execution"])
        self.assertTrue(result["findings"][0]["allow_execution"])


class ManagementPathTests(unittest.TestCase):
    def test_blocks_change_that_cuts_management(self):
        enrollment = mikrotik_management_path_enrollment([{
            "executor_id": "nuc", "management_device": "ccr",
            "depends_on": [{"kind": "interface", "name": "bridge-lan"}],
            "oob_path": False,
        }])
        blocked = gate_network_modification(
            enrollment,
            {"executor_id": "nuc", "target_kind": "interface", "target_name": "bridge-lan"},
            {"independent_recovery": False, "graph_complete": True, "graph_fresh": True},
        )
        self.assertFalse(blocked["allowed"])
        self.assertEqual(blocked["reason"], "would_disconnect_executor")
        allowed = gate_network_modification(
            enrollment,
            {"executor_id": "nuc", "target_kind": "interface", "target_name": "ether8"},
            {"independent_recovery": False, "graph_complete": True, "graph_fresh": True},
        )
        self.assertTrue(allowed["allowed"])
        unverified = gate_network_modification(
            enrollment,
            {"executor_id": "nuc", "target_kind": "interface", "target_name": "ether8"},
            {"independent_recovery": True, "graph_complete": True, "graph_fresh": True},
        )
        self.assertFalse(unverified["allowed"])
