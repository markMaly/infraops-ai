"""PoE/port physical acceptance gate — advisory until enrollment + attestation."""
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.mikrotik_physical_acceptance import (
    mikrotik_poe_cycle_dispatch,
    mikrotik_port_bounce_dispatch,
    poe_cycle_command,
    poe_write_contract,
    port_bounce_command,
    port_write_contract,
)
from resolver.mikrotik_poe_recovery import evaluate_poe_recovery, mikrotik_poe_collect, mikrotik_poe_enrollment
from resolver.mikrotik_port_recovery import evaluate_port_recovery, mikrotik_port_recovery_enrollment


class PhysicalAcceptanceArmingTests(unittest.TestCase):
    def test_poe_stays_advisory_without_acceptance_file(self):
        spec = mikrotik_poe_enrollment([{
            "switch": "crs328", "port": "ether10", "endpoint": "ap1",
            "max_attempts": 2, "cooldown_seconds": 120, "physical_acceptance": True,
        }])[0]
        result = evaluate_poe_recovery(spec, {
            "endpoint_unreachable": True, "endpoint_mapped": True, "endpoint": "ap1",
            "independent_app_ok": False, "now": 1000, "observed": 999, "unknown_device": False,
        }, acceptance_path="/nonexistent/poe-acceptance.json")
        self.assertTrue(result["recovery_candidate"])
        self.assertTrue(result["physical_acceptance"])
        self.assertFalse(result["automatic_recover"])
        self.assertFalse(result["automatic_write"])

    def test_poe_arms_only_with_attestation(self):
        spec = mikrotik_poe_enrollment([{
            "switch": "crs328", "port": "ether10", "endpoint": "ap1",
            "max_attempts": 2, "cooldown_seconds": 120, "physical_acceptance": True,
        }])[0]
        with patch("resolver.mikrotik_physical_acceptance.poe_write_accepted", return_value=True):
            result = evaluate_poe_recovery(spec, {
                "endpoint_unreachable": True, "endpoint_mapped": True, "endpoint": "ap1",
                "independent_app_ok": False, "now": 1000, "observed": 999, "unknown_device": False,
            })
        self.assertTrue(result["recovery_candidate"])
        self.assertTrue(result["automatic_recover"])
        self.assertTrue(result["automatic_write"])

    def test_poe_enrollment_false_never_arms(self):
        spec = mikrotik_poe_enrollment([{
            "switch": "crs328", "port": "ether10", "endpoint": "ap1",
            "max_attempts": 2, "cooldown_seconds": 120, "physical_acceptance": False,
        }])[0]
        with patch("resolver.mikrotik_physical_acceptance.poe_write_accepted", return_value=True):
            result = evaluate_poe_recovery(spec, {
                "endpoint_unreachable": True, "endpoint_mapped": True, "endpoint": "ap1",
                "independent_app_ok": False, "now": 1000, "observed": 999, "unknown_device": False,
            })
        self.assertTrue(result["recovery_candidate"])
        self.assertFalse(result["automatic_recover"])
        self.assertFalse(result["automatic_write"])

    def test_port_arms_only_with_attestation(self):
        access = mikrotik_port_recovery_enrollment([{
            "instance": "crs1:ether8", "device": "crs1", "interface": "ether8",
            "expected_enabled": True, "role": "access", "physical_acceptance": True,
        }])[0]
        with patch("resolver.mikrotik_physical_acceptance.port_write_accepted", return_value=False):
            denied = evaluate_port_recovery(access, {"link_down": True, "link_down_sustained": True, "observed": 999, "device": "crs1", "interface": "ether8"}, now=1000)
        self.assertTrue(denied["recovery_candidate"])
        self.assertFalse(denied["automatic_recover"])
        with patch("resolver.mikrotik_physical_acceptance.port_write_accepted", return_value=True):
            armed = evaluate_port_recovery(access, {"link_down": True, "link_down_sustained": True, "observed": 999, "device": "crs1", "interface": "ether8"}, now=1000)
        self.assertTrue(armed["automatic_recover"])
        self.assertTrue(armed["automatic_write"])

    def test_fixed_commands_reject_freeform(self):
        with self.assertRaises(ValueError):
            poe_cycle_command("bad identity", "ether1", "*1")
        with self.assertRaises(ValueError):
            port_bounce_command("sw1", "ether;bad", "*1")
        cmd = poe_cycle_command("crs328", "ether10", "*A1")
        self.assertIn("poe-out=off", cmd)
        self.assertIn('identity get name] != "crs328"', cmd)
        bounce = port_bounce_command("crs1", "ether8", "*B2")
        self.assertIn("disabled=yes", bounce)
        self.assertEqual(len(poe_write_contract("crs328", "ether10", "ap1")), 64)
        self.assertEqual(len(port_write_contract("crs1", "ether8")), 64)

    def test_armed_collect_does_not_burn_attempts_without_rpc(self):
        enrollment = [{
            "switch": "crs328", "port": "ether10", "endpoint": "ap1",
            "max_attempts": 2, "cooldown_seconds": 120, "physical_acceptance": True,
            "redundant_group": "wifi",
        }]
        obs = [{
            "switch": "crs328", "port": "ether10", "endpoint_unreachable": True,
            "endpoint_mapped": True, "endpoint": "ap1", "independent_app_ok": False,
            "unknown_device": False, "observed": 999,
        }]
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        db = Path(tmp.name) / "poe.sqlite"
        with patch("resolver.mikrotik_physical_acceptance.poe_write_accepted", return_value=True):
            mikrotik_poe_collect(db, enrollment, obs, now=1000.0)
        with sqlite3.connect(db) as conn:
            attempts = conn.execute("SELECT COUNT(*) FROM mikrotik_poe_attempts").fetchone()[0]
            raw = conn.execute("SELECT result FROM mikrotik_poe_latest").fetchone()[0]
        self.assertEqual(attempts, 0)
        self.assertIn("write_pending_executor", raw)

    def test_fail_closed_rpc_stubs(self):
        self.assertEqual(
            mikrotik_poe_cycle_dispatch({"_ui": "full_auto_poe_cycle"})["status"],
            "blocked",
        )
        self.assertEqual(
            mikrotik_port_bounce_dispatch({"_ui": "full_auto_port_bounce"})["status"],
            "blocked",
        )


if __name__ == "__main__":
    unittest.main()
