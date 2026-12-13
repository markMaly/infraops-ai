import tempfile
import sqlite3
import unittest
from pathlib import Path
from resolver.recovery_orchestration import reserve_recovery_target,settle_recovery_reservation,quarantine_orphaned_reservations,dependency_hold,recovery_target

class OrchestrationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER,phase TEXT,grafana TEXT)")
            db.executemany("INSERT INTO resolver_cases VALUES (?,1,'resolving','firing')",[("one",),("two",)])
            db.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,outcome TEXT,operation TEXT)")
    def reserve(self,incident="one",dispatch="a"*64):
        return reserve_recovery_target(self.db,"docker:alloy",incident,1,dispatch,100)
    def test_conflicting_incidents(self):
        self.assertEqual(self.reserve(),"claimed")
        self.assertEqual(self.reserve("two","b"*64),"busy")
    def test_ambiguity_persists(self):
        self.reserve()
        with sqlite3.connect(self.db) as db:
            settle_recovery_reservation(db,"one",1,"escalated",200)
        self.assertEqual(self.reserve("two","b"*64),"quarantined")

    def test_verified_ack_releases_on_escalate_supersession(self):
        """Recurrence: clean awaiting_executor_ack must release on escalate/supersede."""
        self.reserve()
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO resolver_outcomes VALUES ('one',1,'verified_repair',?)",("a"*64,))
            settle_recovery_reservation(db,"one",1,"resolved",200)
            self.assertEqual(db.execute("SELECT state FROM recovery_reservations").fetchone()[0],"awaiting_executor_ack")
            settle_recovery_reservation(db,"one",1,"escalated",210)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],0)
            self.assertEqual(
                db.execute("SELECT state FROM recovery_reservation_history ORDER BY seq DESC LIMIT 1").fetchone()[0],
                "released_superseded",
            )
        self.assertEqual(self.reserve("two","b"*64),"claimed")

    def test_completed_reservation_releases_on_escalate_supersession(self):
        """Production claim path leaves state=completed; supersession must still free target."""
        self.reserve()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE recovery_reservations SET state='completed'")
            settle_recovery_reservation(db,"one",1,"escalated",210)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],0)
        self.assertEqual(self.reserve("two","b"*64),"claimed")
    def test_release_requires_verified_outcome(self):
        self.reserve()
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO resolver_outcomes VALUES ('one',1,'verified_repair',?)",('a'*64,))
            settle_recovery_reservation(db,"one",1,"verification_review",200)
        self.assertEqual(self.reserve("two","b"*64),"busy")
        from resolver.recovery_orchestration import acknowledge_recovery_reservation
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,outcome TEXT)")
            db.execute("INSERT INTO resolver_episodes VALUES ('one',1,'resolved')")
            db.execute("UPDATE resolver_cases SET phase='resolved' WHERE id='one'")
            settle_recovery_reservation(db,"one",1,"resolved",210)
            quarantine_orphaned_reservations(db,220)
            self.assertFalse(acknowledge_recovery_reservation(db,"docker:alloy","one",1,"b"*64,230))
            self.assertTrue(acknowledge_recovery_reservation(db,"docker:alloy","one",1,"a"*64,230))
            self.assertFalse(acknowledge_recovery_reservation(db,"docker:alloy","one",1,"a"*64,240))
        self.assertEqual(self.reserve("two","b"*64),"claimed")
    def test_mismatched_operation_quarantines(self):
        self.reserve()
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO resolver_outcomes VALUES ('one',1,'verified_repair','other-operation')")
            settle_recovery_reservation(db,"one",1,"verification_review",200)
        self.assertEqual(self.reserve("two","b"*64),"quarantined")
    def test_spontaneous_recovery_does_not_release_claim(self):
        self.reserve()
        with sqlite3.connect(self.db) as db:
            settle_recovery_reservation(db,"one",1,"resolved",200)
        self.assertEqual(self.reserve("two","b"*64),"quarantined")
    def test_orphan_and_case_guard(self):
        self.reserve()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_cases SET generation=2 WHERE id='one'")
            quarantine_orphaned_reservations(db,200)
        self.assertEqual(self.reserve(),"case_changed")
        self.assertEqual(self.reserve("two","b"*64),"quarantined")
    def test_dependency_wait_bounded(self):
        case={"phase":"resolving","grafana":"firing","started":100}
        parent={"phase":"verifying","grafana":"firing"}
        self.assertEqual(dependency_hold(case,[parent],110),30)
        self.assertEqual(dependency_hold(case,[parent],270),10)
        self.assertEqual(dependency_hold(case,[parent],281),-1)
        self.assertEqual(dependency_hold(case,[dict(parent,phase='escalated')],281),-1)
        self.assertEqual(dependency_hold(case,[dict(parent,grafana='resolved')],281),-1)
        self.assertEqual(dependency_hold(case,[dict(parent,phase='resolved',grafana='resolved')],281),0)
        self.assertEqual(dependency_hold(dict(case,attempts=1),[parent],110),0)
        self.assertEqual(dependency_hold(case,[dict(parent,phase="escalated")],110),30)
    def test_target_validation(self):
        self.assertEqual(recovery_target("docker","alloy"),"docker:alloy")
        with self.assertRaises(ValueError):
            recovery_target("docker","../alloy")


    def test_plan_and_reservation_commit_together(self):
        from resolver.repair_planner import ensure_repair_plan,build_repair_plan,advance_repair_plan
        with sqlite3.connect(self.db) as db:
            ensure_repair_plan(db,"one",1,build_repair_plan("docker","alloy"))
        self.assertEqual(reserve_recovery_target(self.db,"docker:alloy","one",1,"a"*64,100,plan_advance=advance_repair_plan),"claimed")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT stage FROM repair_plans").fetchone(),("reserve",))
            self.assertEqual(db.execute("SELECT state FROM recovery_reservations").fetchone(),("claimed",))

    def test_denied_plan_rolls_back_partial_transition(self):
        from resolver.repair_planner import ensure_repair_plan,build_repair_plan,advance_repair_plan
        with sqlite3.connect(self.db) as db:
            ensure_repair_plan(db,"one",1,build_repair_plan("docker","alloy"))
        def deny(db,incident,generation,stage):
            advance_repair_plan(db,incident,generation,stage)
            return False
        self.assertEqual(reserve_recovery_target(self.db,"docker:alloy","one",1,"a"*64,100,plan_advance=deny),"plan_conflict")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT stage FROM repair_plans").fetchone(),("precheck",))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservation_history").fetchone()[0],0)
        self.assertEqual(self.reserve("two","b"*64),"claimed")

    def test_plan_exception_rolls_back_transition(self):
        from resolver.repair_planner import ensure_repair_plan,build_repair_plan,advance_repair_plan
        with sqlite3.connect(self.db) as db:
            ensure_repair_plan(db,"one",1,build_repair_plan("docker","alloy"))
        def fail(db,incident,generation,stage):
            advance_repair_plan(db,incident,generation,stage)
            raise RuntimeError("interrupted")
        with self.assertRaises(RuntimeError):
            reserve_recovery_target(self.db,"docker:alloy","one",1,"a"*64,100,plan_advance=fail)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT stage FROM repair_plans").fetchone(),("precheck",))
        self.assertEqual(self.reserve("two","b"*64),"claimed")


    def test_pre_dispatch_crash_releases_only_proven_unstarted_claim(self):
        from resolver.recovery_orchestration import release_undispatched_reservations
        from resolver.repair_planner import ensure_repair_plan,build_repair_plan,advance_repair_plan
        with sqlite3.connect(self.db) as db:
            db.execute("ALTER TABLE resolver_cases ADD COLUMN attempts INTEGER DEFAULT 0")
            db.execute("ALTER TABLE resolver_cases ADD COLUMN operation TEXT")
            db.execute("ALTER TABLE resolver_cases ADD COLUMN attempt_at REAL")
            db.execute("ALTER TABLE resolver_cases ADD COLUMN detail TEXT")
            db.execute("ALTER TABLE resolver_cases ADD COLUMN fingerprint TEXT DEFAULT 'fp'")
            db.execute("DROP TABLE resolver_outcomes")
            db.execute("CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,detail TEXT,created REAL)")
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,ended REAL,outcome TEXT)")
            db.execute("CREATE TABLE incidents(id TEXT,state TEXT,updated REAL)")
            ensure_repair_plan(db,"one",1,build_repair_plan("docker","alloy"))
        self.assertEqual(reserve_recovery_target(self.db,"docker:alloy","one",1,"a"*64,100,plan_advance=advance_repair_plan,staged=True),"claimed")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(release_undispatched_reservations(db,200),1)
            self.assertEqual(db.execute("SELECT phase FROM resolver_cases WHERE id='one'").fetchone(),("escalated",))
            self.assertEqual(db.execute("SELECT state FROM recovery_reservation_history ORDER BY seq").fetchall(),[("pre_dispatch",),("released_undispatched",)])
            self.assertEqual(db.execute("SELECT outcome,attempts FROM resolver_outcomes").fetchall(),[("escalated",0)])
        self.assertEqual(self.reserve("two","b"*64),"claimed")

    def test_dispatch_marker_prevents_automatic_release(self):
        from resolver.recovery_orchestration import mark_recovery_dispatch,release_undispatched_reservations
        from resolver.repair_planner import ensure_repair_plan,build_repair_plan,advance_repair_plan
        with sqlite3.connect(self.db) as db:
            db.execute("ALTER TABLE resolver_cases ADD COLUMN attempts INTEGER DEFAULT 0")
            db.execute("ALTER TABLE resolver_cases ADD COLUMN operation TEXT")
            db.execute("ALTER TABLE resolver_cases ADD COLUMN attempt_at REAL")
            ensure_repair_plan(db,"one",1,build_repair_plan("docker","alloy"))
        self.assertEqual(reserve_recovery_target(self.db,"docker:alloy","one",1,"a"*64,100,plan_advance=advance_repair_plan,staged=True),"claimed")
        with sqlite3.connect(self.db) as db:
            self.assertTrue(mark_recovery_dispatch(db,"one",1,110))
            self.assertFalse(mark_recovery_dispatch(db,"one",1,111))
            self.assertEqual(release_undispatched_reservations(db,200),0)
            quarantine_orphaned_reservations(db,200)
        self.assertEqual(self.reserve("two","b"*64),"quarantined")


    def test_duplicate_live_dispatch_with_missing_history_is_rejected(self):
        self.assertEqual(self.reserve(),"claimed")
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM recovery_reservation_history")
        self.assertEqual(reserve_recovery_target(self.db,"docker:loki","two",1,"a"*64,101),"duplicate")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],1)


    def test_conflicting_operation_blocks_acknowledgement(self):
        from resolver.recovery_orchestration import acknowledge_recovery_reservation
        self.reserve()
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,outcome TEXT)")
            db.execute("INSERT INTO resolver_episodes VALUES ('one',1,'resolved')")
            db.execute("UPDATE resolver_cases SET phase='resolved' WHERE id='one'")
            db.execute("INSERT INTO resolver_outcomes VALUES ('one',1,'verified_repair',?)",("a"*64,))
            settle_recovery_reservation(db,"one",1,"resolved",200)
            db.execute("INSERT INTO resolver_outcomes VALUES ('one',1,'verified_repair',?)",("b"*64,))
            self.assertFalse(acknowledge_recovery_reservation(db,"docker:alloy","one",1,"a"*64,210))
            self.assertEqual(db.execute("SELECT state FROM recovery_reservations").fetchone()[0],"awaiting_executor_ack")

    def test_same_generation_cannot_reserve_second_target(self):
        self.assertEqual(self.reserve(),"claimed")
        self.assertEqual(reserve_recovery_target(self.db,"docker:loki","one",1,"b"*64,101),"busy")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM recovery_reservations").fetchone()[0],1)

    def test_invalid_reservation_timestamp(self):
        for stamp in (True,-1,float("nan"),float("inf")):
            with self.assertRaises(ValueError):
                reserve_recovery_target(self.db,"docker:alloy","one",1,"a"*64,stamp)


    def test_network_and_service_reservations_are_mutually_exclusive(self):
        for first,second in (("network:port","service:dns1"),("service:dns1","network:port")):
            with self.subTest(first=first):
                with sqlite3.connect(self.db) as db:
                    db.execute("DROP TABLE IF EXISTS recovery_reservations")
                    db.execute("DROP TABLE IF EXISTS recovery_reservation_history")
                self.assertEqual(reserve_recovery_target(self.db,first,"one",1,"a"*64,100),"claimed")
                self.assertEqual(reserve_recovery_target(self.db,second,"two",1,"b"*64,101),"busy")
                with sqlite3.connect(self.db) as db:
                    settle_recovery_reservation(db,"one",1,"escalated",102)
                self.assertEqual(reserve_recovery_target(self.db,second,"two",1,"b"*64,103),"busy")


    def test_same_alias_cross_adapter_quarantine_blocks_other_writer(self):
        for first,second in (("service:dns1","docker:dns1"),("docker:dns1","service:dns1")):
            with self.subTest(first=first):
                with sqlite3.connect(self.db) as db:
                    db.execute("DROP TABLE IF EXISTS recovery_reservations")
                    db.execute("DROP TABLE IF EXISTS recovery_reservation_history")
                self.assertEqual(reserve_recovery_target(self.db,first,"one",1,"a"*64,100),"claimed")
                self.assertEqual(reserve_recovery_target(self.db,second,"two",1,"b"*64,101),"busy")
                with sqlite3.connect(self.db) as db:
                    settle_recovery_reservation(db,"one",1,"escalated",102)
                self.assertEqual(reserve_recovery_target(self.db,second,"two",1,"b"*64,103),"busy")


    def test_transitive_failure_domains_block_quarantined_dependency(self):
        import json
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"recovery_failure_domains":[["service:dns1","docker:alloy"],["docker:alloy","service:dns2"]]}),))
        self.assertEqual(reserve_recovery_target(self.db,"service:dns1","one",1,"a"*64,100),"claimed")
        with sqlite3.connect(self.db) as db:
            settle_recovery_reservation(db,"one",1,"escalated",101)
        self.assertEqual(reserve_recovery_target(self.db,"service:dns2","two",1,"b"*64,102),"busy")
        self.assertEqual(reserve_recovery_target(self.db,"service:unrelated","two",1,"b"*64,103),"claimed")

    def test_malformed_failure_domain_blocks_reservation(self):
        import json
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"recovery_failure_domains":[["invalid"]]}),))
        self.assertEqual(reserve_recovery_target(self.db,"service:dns1","one",1,"a"*64,100),"topology_unavailable")
