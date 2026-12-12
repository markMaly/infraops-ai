import hashlib
import hmac
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.worker_inputs import test_inject_enabled
from resolver.remote_site_agent import (
    _canonical_observation_body, ingest_signed_observations, remote_site_agent_snapshot,
)
from resolver.continuous_inspection import continuous_inspection_collect, continuous_inspection_snapshot
from resolver.recovery_eligibility import recovery_eligibility_collect, recovery_eligibility_snapshot
from resolver.mikrotik_poe_recovery import evaluate_poe_recovery, mikrotik_poe_enrollment


class AuditNRegressionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "state.db")

    def test_conflicting_production_markers(self):
        with patch.dict(os.environ, {"INFRAOPS_DEPLOYMENT": "dev", "INFRAOPS_ENV": "production", "TEST_INJECT": "1"}):
            with self.assertRaises(RuntimeError):
                test_inject_enabled("TEST_INJECT")

    def test_remote_agents_and_source_order(self):
        enrollment = [{"agent_id": a, "site_id": s, "write_authority_enrolled": False}
                      for a, s in (("a", "bernolakovo"), ("b", "malachov"))]
        def ingest(agent, observed, nonce, up):
            events = []
            body = _canonical_observation_body(events, up, observed=observed, nonce=nonce)
            mac = hmac.new(b"test-key", agent.encode() + b"\n" + body, hashlib.sha256).hexdigest()
            return ingest_signed_observations(self.db, enrollment, agent, events, up,
                                              secret="test-key", mac=mac, observed=observed, nonce=nonce, now=1000)
        ingest("a", 990, "nonce0001", True)
        ingest("b", 995, "nonce0002", True)
        ingest("a", 980, "nonce0003", False)
        agents = {a["agent_id"]: a for a in remote_site_agent_snapshot(self.db, now=1000)["agents"]}
        self.assertEqual(set(agents), {"a", "b"})
        self.assertTrue(agents["a"]["connectivity_up"])
        self.assertEqual(agents["a"]["observed"], 990)
        with self.assertRaises(ValueError):
            ingest("a", 990, "nonce0001", True)

    def test_inspection_budget_and_mixed_stale_batch(self):
        specs = [{"target": "dns", "site": "bernolakovo", "checks": ["dns_resolution", "device_availability"],
                  "criticality": "critical", "interval_seconds": 30}]
        calls = []
        def reader(spec):
            calls.append(spec)
            with sqlite3.connect(self.db, timeout=0.1) as db:
                db.execute("BEGIN IMMEDIATE")
            return {k: {"status": "healthy", "observed": 100, "evidence": True} for k in specs[0]["checks"]}
        continuous_inspection_collect(self.db, specs, observation_reader=reader, now=100)
        continuous_inspection_collect(self.db, specs, observation_reader=reader, now=101)
        self.assertEqual(len(calls), 1)
        result = continuous_inspection_collect(self.db, specs, {
            "dns": {"dns_resolution": {"status": "down", "observed": 99, "evidence": True},
                    "device_availability": {"status": "healthy", "observed": 130, "evidence": True}}}, now=130)
        self.assertTrue(result[0]["skipped"])
        self.assertFalse(result[0]["incident_candidate"])
        self.assertEqual(continuous_inspection_snapshot(self.db, now=130)["targets"][0]["observed"], 100)

    def test_eligibility_site_isolation_and_unknown_policy(self):
        enrollment = [{"resource_id": "dns", "site_id": site, "capability": "start",
                       "domain": "dns", "physical_acceptance": True}
                      for site in ("bernolakovo", "malachov")]
        for site in ("bernolakovo", "malachov"):
            result = recovery_eligibility_collect(self.db, enrollment,
                {"resource_id": "dns", "site_id": site, "incident_id": "case", "generation": 1,
                 "evidence_sufficient": True},
                {"emergency_stop": False, "fencing_ok": True, "independent_verification": True},
                {"dns": 4}, now=100)
            self.assertNotEqual(result["classification"], "automatically_recoverable")
        self.assertEqual(len(recovery_eligibility_snapshot(self.db, now=100)["resources"]), 2)

    def test_poe_stale_evidence_never_arms(self):
        spec = mikrotik_poe_enrollment([{"switch": "crs", "port": "ether1", "endpoint": "ap",
            "max_attempts": 2, "cooldown_seconds": 60, "physical_acceptance": True}])[0]
        with patch("resolver.mikrotik_physical_acceptance.poe_write_accepted", return_value=True):
            for stamp in (None, 1, 2000):
                result = evaluate_poe_recovery(spec, {"endpoint_unreachable": True, "endpoint_mapped": True,
                    "endpoint": "ap", "independent_app_ok": False, "now": 1000, "observed": stamp})
                self.assertFalse(result["recovery_candidate"])
                self.assertFalse(result["automatic_write"])
