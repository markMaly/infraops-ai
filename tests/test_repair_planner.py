import sqlite3
import unittest
from resolver.repair_planner import build_repair_plan,ensure_repair_plan,advance_repair_plan,repair_plan_transition,halt_interrupted_plans

class RepairPlannerTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,outcome TEXT,operation TEXT)")
        self.db.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER,phase TEXT)")
        self.db.execute("INSERT INTO resolver_cases VALUES ('inc',1,'resolving')")
        self.plan=build_repair_plan("technitium","dns1")
        self.assertEqual(ensure_repair_plan(self.db,"inc",1,self.plan),"precheck")
    def step(self,stage):
        return advance_repair_plan(self.db,"inc",1,stage)
    def phase(self,phase):
        return repair_plan_transition(self.db,"inc",1,phase)
    def test_complete_ordered_plan(self):
        self.assertTrue(self.step("reserve"))
        self.assertTrue(self.phase("dispatching"))
        self.assertTrue(self.phase("verifying"))
        # Phase advances before verified_repair proof is committed.
        self.assertTrue(self.phase("verification_review"))
        self.db.execute("INSERT INTO resolver_outcomes VALUES ('inc',1,'verified_repair','op')")
        self.assertTrue(self.phase("resolved"))
        self.assertFalse(self.phase("dispatching"))
    def test_no_write_without_reservation(self):
        self.assertFalse(self.phase("dispatching"))
        self.assertFalse(self.phase("resolved"))
    def test_no_replay_after_dispatch(self):
        self.step("reserve")
        self.phase("dispatching")
        self.assertFalse(self.phase("dispatching"))
        self.phase("verifying")
        self.assertFalse(self.phase("planning"))
        self.assertFalse(self.phase("dispatching"))
    def test_spontaneous_recovery_only(self):
        self.db.execute("INSERT INTO resolver_outcomes VALUES ('inc',1,'observed_recovery',NULL)")
        self.assertTrue(self.phase("verification_review"))
        self.assertTrue(self.phase("resolved"))
    def test_immutable_target(self):
        self.assertEqual(ensure_repair_plan(self.db,"inc",1,build_repair_plan("technitium","dns2")),"conflict")
        with self.assertRaises(ValueError):
            ensure_repair_plan(self.db,"inc",1,dict(self.plan,steps=["reboot"]))
    def test_interruption_halts_plan(self):
        self.step("reserve")
        self.phase("dispatching")
        self.db.execute("UPDATE resolver_cases SET phase='escalated'")
        halt_interrupted_plans(self.db)
        self.assertFalse(self.phase("verifying"))
        self.assertEqual(ensure_repair_plan(self.db,"inc",1,self.plan),"halted")
    def test_explicit_escalation_stops_plan(self):
        self.assertTrue(self.phase("escalated"))
        self.assertFalse(self.step("reserve"))
    def test_unknown_docker_target(self):
        with self.assertRaises(ValueError):
            build_repair_plan("docker","prometheus")


    def test_conflicting_outcomes_block_review(self):
        self.step("reserve")
        self.phase("dispatching")
        self.phase("verifying")
        self.db.execute("INSERT INTO resolver_outcomes VALUES ('inc',1,'verified_repair','op')")
        self.db.execute("INSERT INTO resolver_outcomes VALUES ('inc',1,'observed_recovery',NULL)")
        self.assertFalse(self.phase("verification_review"))
        self.assertEqual(self.db.execute("SELECT stage FROM repair_plans").fetchone()[0],"verify")

    def test_late_escalation_blocks_completion(self):
        self.step("reserve")
        self.phase("dispatching")
        self.phase("verifying")
        self.db.execute("INSERT INTO resolver_outcomes VALUES ('inc',1,'verified_repair','op')")
        self.assertTrue(self.phase("verification_review"))
        self.db.execute("INSERT INTO resolver_outcomes VALUES ('inc',1,'escalated','op')")
        self.assertFalse(self.phase("resolved"))
        self.assertEqual(self.db.execute("SELECT stage FROM repair_plans").fetchone()[0],"review")
