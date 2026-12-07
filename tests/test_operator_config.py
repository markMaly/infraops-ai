"""Operator-config overlay: UI catalog, derive, and effective env precedence."""
import json
import tempfile
import unittest
from pathlib import Path

from resolver.operator_config import (
    operator_config_derive,
    operator_config_request,
    operator_config_save,
    operator_config_snapshot,
)
from resolver.worker_inputs import env_flag, env_json
import resolver.worker_inputs as worker_inputs


class OperatorConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "cfg.sqlite")
        self._prev = worker_inputs.operator_config_overlay_get if hasattr(worker_inputs, "operator_config_overlay_get") else None

        def _get(name, database=None):
            from resolver.operator_config import operator_config_overlay_get
            return operator_config_overlay_get(name, database=self.db)

        # Point overlay reads used by env_* helpers at this test DB.
        import resolver.operator_config as oc
        self._orig = oc.operator_config_overlay_get

        def bound(name, database=None):
            return self._orig(name, database=self.db)

        oc.operator_config_overlay_get = bound
        worker_inputs.operator_config_overlay_get = bound
        self.addCleanup(lambda: setattr(oc, "operator_config_overlay_get", self._orig))

    def test_snapshot_redacts_secrets(self):
        from cryptography.fernet import Fernet
        from unittest.mock import patch
        import sqlite3
        with patch.dict("os.environ",{"INFRAOPS_CREDENTIAL_KEY":Fernet.generate_key().decode()}):
            operator_config_save(self.db, {"INFRAOPS_REMOTE_SITE_AGENT_TRANSPORT_SECRET": "supersecret"})
            snap = operator_config_snapshot(self.db)
            with sqlite3.connect(self.db) as db:
                stored = db.execute("SELECT value FROM operator_config WHERE key LIKE '%TRANSPORT_SECRET'").fetchone()[0]
            self.assertTrue(stored.startswith("fernet:v1:"))
            self.assertNotIn("supersecret",stored)
            from resolver.operator_config import operator_config_overlay_get
            self.assertEqual(operator_config_overlay_get("INFRAOPS_REMOTE_SITE_AGENT_TRANSPORT_SECRET",self.db),"supersecret")
        secret = next(i for i in snap["groups"]["secrets"] if i["key"].endswith("TRANSPORT_SECRET"))
        self.assertTrue(secret["configured"])
        self.assertIsNone(secret["value"])

    def test_legacy_plaintext_secret_is_not_used(self):
        import sqlite3
        from resolver.operator_config import operator_config_overlay_get
        operator_config_snapshot(self.db)
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO operator_config VALUES (?,?,?,?)",("INFRAOPS_REMOTE_SITE_AGENT_TRANSPORT_SECRET","legacysecret",1,"ui"))
        with self.assertRaises(RuntimeError):
            operator_config_overlay_get("INFRAOPS_REMOTE_SITE_AGENT_TRANSPORT_SECRET",self.db)
        entry=operator_config_snapshot(self.db)["groups"]["secrets"][0]
        self.assertTrue(entry["replacement_required"])
        self.assertIsNone(entry["value"])

    def test_flag_and_enrollment_overlay_beats_env(self):
        import os
        os.environ["INFRAOPS_MIKROTIK_POE_ENABLED"] = "0"
        operator_config_save(self.db, {"INFRAOPS_MIKROTIK_POE_ENABLED": True})
        self.assertTrue(env_flag("INFRAOPS_MIKROTIK_POE_ENABLED"))
        enrollment = [{
            "switch": "crs328", "port": "ether10", "endpoint": "ap1",
            "max_attempts": 2, "cooldown_seconds": 120, "physical_acceptance": False,
        }]
        operator_config_save(self.db, {"INFRAOPS_MIKROTIK_POE_ENROLLMENT": enrollment})
        loaded = env_json("INFRAOPS_MIKROTIK_POE_ENROLLMENT", "[]")
        self.assertEqual(loaded[0]["switch"], "crs328")

    def test_derive_scenario_and_poe_defaults(self):
        scenario = operator_config_derive("scenario_contract", {"scenario": "dns-redundancy-v2"})
        self.assertEqual(scenario["scenario"], "dns-redundancy-v2")
        self.assertEqual(len(scenario["contract_sha256"]), 64)
        self.assertEqual(scenario["steps"], ["dns1", "dns2"])
        poe = operator_config_derive("poe_defaults", {"switch": "crs328", "port": "ether8", "endpoint": "ap1"})
        self.assertEqual(poe["max_attempts"], 2)
        self.assertFalse(poe["physical_acceptance"])
        poll = operator_config_derive("inspection_max_poll", {"interval_seconds": 300})
        self.assertEqual(poll["max_poll_per_hour"], 12)

    def test_forward_binding_auto_contract(self):
        from resolver.recovery_scenarios import recovery_scenario
        fp = "a" * 64
        contract = recovery_scenario("dns-redundancy-v2")["contract_sha256"]
        result = operator_config_request(self.db, {
            "action": "save",
            "values": {
                "INFRAOPS_FORWARD_RECOVERY_BINDINGS": {
                    fp: {"scenario": "dns-redundancy-v2", "targets": {"dns1": "dns1", "dns2": "dns2"}},
                }
            },
        })
        saved = result["groups"]["forward"][0]["value"][fp]
        self.assertEqual(saved["contract_sha256"], contract)

    def test_dns_peer_clone(self):
        peer = operator_config_derive("dns_peer_clone", {
            "instance": "dns1", "device": "tech1", "kind": "technitium",
            "dns_server": "dns1", "probe_domain": "probe.example",
            "expected_address": "1.2.3.4", "unit": "technitium.service",
        })
        self.assertEqual(peer["instance"], "dns2")
        self.assertEqual(peer["device"], "tech2")


if __name__ == "__main__":
    unittest.main()
