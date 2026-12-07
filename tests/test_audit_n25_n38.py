import hashlib
import hmac
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.ai_compute_scheduler import (
    ai_compute_scheduler_collect, ai_scheduler_claim, ai_scheduler_finish, ai_scheduler_ledger,
)
from resolver.cross_site_dr import cross_site_dr_live_evidence, CAPABILITY_KEYS
from resolver.distributed_incidents import (
    cross_site_coordination_claim, cross_site_coordination_finish, cross_site_coordination_snapshot,
)
from resolver.remote_site_agent import _canonical_observation_body, ingest_signed_observations
from resolver.operator_config import operator_config_save


class DurableAuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name) / "state.db")

    def test_job_claim_and_no_expiry_replay(self):
        enrollment = [{"control_plane": "nuc", "wol_enabled": True, "cloud_permitted": False,
                       "idle_shutdown_protected": True}]
        jobs = [{"job_id": "j1", "kind": "gpu_inference", "priority": "high"},
                {"job_id": "j2", "kind": "gpu_inference", "priority": "normal"}]
        ready = {"compute_ready": True, "model_ready": True, "protected_active": False, "observed": 100}
        ai_compute_scheduler_collect(self.db, enrollment, jobs, ready, now=100)
        token = ai_scheduler_claim(self.db, "nuc", "j1", readiness=ready, now=100, lease_seconds=10)
        self.assertTrue(token)
        self.assertIsNone(ai_scheduler_claim(self.db, "nuc", "j2", readiness=ready, now=101))
        self.assertFalse(ai_scheduler_finish(self.db, "nuc", "j1", "wrong", "completed", now=101))
        self.assertIsNone(ai_scheduler_claim(self.db, "nuc", "j2", readiness=ready, now=111))
        states = {j["job_id"]: j["state"] for j in ai_scheduler_ledger(self.db)}
        self.assertEqual(states["j1"], "uncertain")
        ai_compute_scheduler_collect(self.db, enrollment, jobs, ready, now=112)
        self.assertEqual({j["job_id"]: j["state"] for j in ai_scheduler_ledger(self.db)}["j1"], "uncertain")

    def test_coordination_quarantine_survives_reopen(self):
        token = cross_site_coordination_claim(self.db, "shared-dns", "bernolakovo", 1, now=100)
        self.assertTrue(token)
        self.assertIsNone(cross_site_coordination_claim(self.db, "shared-dns", "malachov", 1, now=10000))
        self.assertTrue(cross_site_coordination_finish(self.db, "shared-dns", "bernolakovo", 1, token, now=101))
        self.assertEqual(cross_site_coordination_snapshot(self.db)[0]["state"], "quarantined")
        self.assertFalse(cross_site_coordination_finish(self.db, "shared-dns", "malachov", 1, token, verified_complete=True, now=102))
        self.assertFalse(cross_site_coordination_finish(self.db, "shared-dns", "bernolakovo", 1, token, verified_complete=True, now=103))
        def proof(dep,owner,gen,tok):
            return dict(dependency=dep,owner=owner,generation=gen,token=tok,quiescent=True,terminal=True,executor_id="local",evidence_id="result1",observed=103)
        self.assertTrue(cross_site_coordination_finish(self.db, "shared-dns", "bernolakovo", 1, token, verified_complete=True, proof_reader=proof, now=103))
        self.assertTrue(cross_site_coordination_claim(self.db, "shared-dns", "malachov", 2, now=104))

    def test_signed_dr_source_pinned_and_fresh(self):
        plan = [{"plan_id": "dr", "primary_site": "bernolakovo", "secondary_site": "malachov",
                 "capabilities": {k: True for k in CAPABILITY_KEYS}}]
        agents = [{"agent_id": "remote", "site_id": "malachov", "write_authority_enrolled": False}]
        capacity = {"site_id": "malachov", "observed": 100, "secondary_capacity_sufficient": True}
        events = [{"kind": "diagnostic", "observed":100,"held_during_outage":False,"payload": {"type": "dr_readiness", "plan_id": "dr",
                    "capacity": capacity, "tests": []}}]
        body = _canonical_observation_body(events, True, observed=100, nonce="nonce0001")
        mac = hmac.new(b"x"*32, b"remote\n" + body, hashlib.sha256).hexdigest()
        ingest_signed_observations(self.db, agents, "remote", events, True, secret="x"*32,
                                   mac=mac, observed=100, nonce="nonce0001", now=100)
        self.assertEqual(cross_site_dr_live_evidence(self.db, plan, "remote", now=101), (None, None))
        self.assertEqual(cross_site_dr_live_evidence(self.db, plan, "remote", now=101, remote_enrollment=agents, remote_keys={"remote":"x"*32}), (capacity, []))
        self.assertEqual(cross_site_dr_live_evidence(self.db, plan, "remote", now=101, remote_enrollment=agents, remote_keys={"remote":"y"*32}), (None, None))
        self.assertEqual(cross_site_dr_live_evidence(self.db, plan, "remote", now=101, remote_enrollment=[], remote_keys={"remote":"x"*32}), (None, None))
        self.assertEqual(cross_site_dr_live_evidence(self.db, plan, "wrong", now=101), (None, None))
        self.assertEqual(cross_site_dr_live_evidence(self.db, plan, "remote", now=401), (None, None))

    def test_executor_fencing_cannot_be_changed_by_ui(self):
        with self.assertRaises(ValueError):
            operator_config_save(self.db, {"INFRAOPS_REQUIRE_DEVICE_FENCING": False})
