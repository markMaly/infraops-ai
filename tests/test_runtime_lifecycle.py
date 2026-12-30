import json
import os
import sqlite3
import time
import unittest
from unittest.mock import Mock
import test_upgrade_v232 as legacy
from resolver import recovery_orchestration as recovery
from resolver import repair_planner as planner

SECURE_INBOX_OPEN = hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_NONBLOCK')

class RuntimeLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        for module,names in ((recovery,("reserve_recovery_target","recovery_target","release_undispatched_reservations","quarantine_orphaned_reservations","mark_recovery_dispatch","settle_recovery_reservation")),(planner,("repair_plan_transition","advance_repair_plan","halt_interrupted_plans"))):
            for name in names:
                self.env[name]=getattr(module,name)
        self.env["resolver_init"]()
    def test_fresh_startup_creates_schema(self):
        self.assertEqual(self.f.rows("recovery_reservations"),[])
        self.assertEqual(self.f.rows("repair_plans"),[])
    @unittest.skipUnless(SECURE_INBOX_OPEN, 'requires POSIX secure inbox open flags')
    def test_invalid_batch_rolls_back(self):
        good={"id":"a","fingerprint":"fp","received":time.time(),"status":"firing","labels":{}}
        path=self.f.inbox/"bad.json"
        path.write_text(json.dumps([good,dict(good,id="b",received=True)]))
        self.env["resolver_ingest"]()
        self.assertTrue(path.with_suffix(".bad").exists())
        self.assertEqual(self.f.rows("resolver_cases"),[])
    @unittest.skipUnless(SECURE_INBOX_OPEN, 'requires POSIX secure inbox open flags')
    def test_generation_supersession_quarantines_previous_claim(self):
        now=time.time()-10
        self.f.event(received=now)
        self.f.phase("resolving")
        self.assertEqual(recovery.reserve_recovery_target(self.f.db,"docker:alloy","alert-1",1,"a"*64),"claimed")
        self.f.event("resolved",received=now+1)
        self.f.event(received=now+2)
        self.assertEqual(self.f.case()["generation"],2)
        self.assertEqual(self.f.rows("recovery_reservations")[0][-1],"quarantined")
        self.assertFalse(self.env["resolver_move"]("alert-1",1,"resolved","stale"))
        self.f.rpc.assert_not_called()
    def test_dispatch_plan_and_reservation_commit_together(self):
        self.f.event()
        self.f.phase("resolving")
        with sqlite3.connect(self.f.db) as db:
            planner.ensure_repair_plan(db,"alert-1",1,planner.build_repair_plan("docker","alloy"))
        self.assertEqual(recovery.reserve_recovery_target(self.f.db,"docker:alloy","alert-1",1,"a"*64,plan_advance=planner.advance_repair_plan,staged=True),"claimed")
        self.assertTrue(self.env["resolver_move"]("alert-1",1,"dispatching","boundary",attempts=1,attempt_at=time.time()))
        self.assertEqual(self.f.rows("recovery_reservations")[0][-1],"claimed")
        self.assertEqual(self.f.rows("repair_plans")[0][4],"dispatch")
        self.env["resolver_worker_restarted"]("incident")
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertEqual(self.f.rows("recovery_reservations")[0][-1],"quarantined")
        self.f.rpc.assert_not_called()
    def test_multi_dispatch_rechecks_live_stop_after_claim(self):
        from unittest.mock import patch
        self.f.event()
        self.f.phase("resolving")
        case=self.f.case()
        binding={"plan":"test","contract_sha256":"a"*64}
        probes={"test":True}
        policy={"auto_mode":"full","emergency_stop":False}
        def move(*args,**kwargs):
            if args[2]=="dispatching":
                policy["emergency_stop"]=True
            return True
        current=dict(case,phase="dispatching",attempts=1,operation=None,grafana="firing")
        rpc=Mock(return_value={"status":"ready","plan":"test","contract_sha256":"a"*64,"authority":"none"})
        with patch.dict(self.env,{"resolver_settings":lambda:dict(policy),"resolver_multi_health_probes":lambda *_:probes,"resolver_multi_enrollment":lambda *_:binding,"resolver_bind_multi_dispatch":lambda *_:True,"resolver_move":move,"resolver_case":lambda *_:current,"device_rpc":rpc}):
            self.env["resolver_multi_dispatch_tick"](case,binding)
        rpc.assert_called_once_with({"_ui":"multi_repair_readiness","plan":"test","contract_sha256":"a"*64})

    def test_verification_proof_failure_rolls_back_phase(self):
        self.f.event()
        self.f.phase("verifying")
        move=self.env["resolver_move"]
        def fail(db):
            db.execute("INSERT INTO resolver_journal(incident,ts,phase,data) VALUES ('alert-1',1,'proof_test','{}')")
            raise sqlite3.OperationalError("simulated proof failure")
        with self.assertRaises(sqlite3.OperationalError):
            move("alert-1",1,"verification_review","proof",expected_phase="verifying",verification_writer=fail)
        self.assertEqual(self.f.case()["phase"],"verifying")
        self.assertFalse(any(row[3]=="proof_test" for row in self.f.rows("resolver_journal")))
        self.assertFalse(move("alert-1",1,"verification_review","proof",expected_phase="verifying",verification_writer=lambda db:False))
        self.assertEqual(self.f.case()["phase"],"verifying")

    def test_out_of_order_plan_transition_never_dispatches(self):
        self.f.event()
        self.f.phase("resolving")
        with sqlite3.connect(self.f.db) as db:
            planner.ensure_repair_plan(db,"alert-1",1,planner.build_repair_plan("docker","alloy"))
        self.assertFalse(self.env["resolver_move"]("alert-1",1,"dispatching","denied",attempts=1))
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertEqual(self.f.case()["attempts"],0)
        self.assertEqual(self.f.rows("repair_plans")[0][4],"halted")
        self.f.rpc.assert_not_called()


    def test_dead_worker_releases_only_pre_dispatch_reservation(self):
        self.f.event()
        self.f.phase("resolving")
        with sqlite3.connect(self.f.db) as db:
            planner.ensure_repair_plan(db,"alert-1",1,planner.build_repair_plan("docker","alloy"))
        self.assertEqual(recovery.reserve_recovery_target(self.f.db,"docker:alloy","alert-1",1,"a"*64,plan_advance=planner.advance_repair_plan,staged=True),"claimed")
        self.env["resolver_worker_heartbeat"]("incident","running")
        self.env["resolver_worker_restarted"]("incident")
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertEqual(self.f.rows("recovery_reservations"),[])
        self.assertEqual(self.f.rows("recovery_reservation_history")[-1][5],"released_undispatched")
        self.assertEqual(self.f.rows("resolver_outcomes")[0][3],"escalated")
        self.assertEqual(self.f.rows("repair_plans")[0][4],"halted")
        self.assertEqual(self.env["resolver_worker_health"]()["incident"]["status"],"unobservable")
        self.f.rpc.assert_not_called()

    def test_nonincident_restart_preserves_active_repair(self):
        self.f.event()
        self.f.phase("dispatching",attempts=1)
        self.env["resolver_worker_heartbeat"]("jira","running")
        self.env["resolver_worker_restarted"]("jira")
        self.assertEqual(self.f.case()["phase"],"dispatching")
        self.assertEqual(self.f.rows("resolver_outcomes"),[])
        self.assertEqual(self.env["resolver_worker_health"]()["jira"]["status"],"unobservable")
        self.f.rpc.assert_not_called()

    def test_stalled_worker_notification_never_mutates_case(self):
        from unittest.mock import patch
        self.f.event()
        self.f.phase("dispatching",attempts=1)
        before=self.f.case()
        with patch("builtins.print") as log:
            self.env["resolver_worker_stalled"]("incident")
            log.assert_called_once()
        self.assertEqual(self.f.case(),before)
        self.assertEqual(self.f.rows("resolver_outcomes"),[])
        self.f.rpc.assert_not_called()


    def test_terminal_phase_cannot_be_reopened_by_stale_worker(self):
        self.f.event()
        move=self.env["resolver_move"]
        self.assertTrue(move("alert-1",1,"escalated","terminal"))
        before=self.f.case()
        self.assertFalse(move("alert-1",1,"resolving","stale"))
        self.assertEqual(self.f.case(),before)

    def test_ai_stage_claim_cannot_be_repeated(self):
        self.f.event()
        self.f.phase("diagnosing")
        move=self.env["resolver_move"]
        self.assertTrue(move("alert-1",1,"analysis_running","claim",expected_phase="diagnosing"))
        self.assertFalse(move("alert-1",1,"analysis_running","duplicate",expected_phase="diagnosing"))
        self.assertTrue(move("alert-1",1,"escalated","interrupted"))
        self.assertFalse(move("alert-1",1,"planning","stale completion",expected_phase="analysis_running"))
        self.assertEqual(self.f.case()["phase"],"escalated")


    def test_startup_interrupted_stage_persists_negative_outcome(self):
        self.f.event()
        self.f.phase("dispatching",attempts=1)
        self.env["resolver_init"]()
        self.env["resolver_init"]()
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertEqual([r[3] for r in self.f.rows("resolver_outcomes")],["escalated"])
        self.assertEqual(len([r for r in self.f.rows("resolver_journal") if r[3]=="startup_recovery"]),1)

    @unittest.skipUnless(SECURE_INBOX_OPEN, 'requires POSIX secure inbox open flags')
    def test_oversized_inbox_and_quarantine_collision(self):
        path=self.f.inbox/"bad.json"
        previous=path.with_suffix(".bad")
        previous.write_text("original evidence")
        path.write_bytes(b"x"*4194305)
        self.env["resolver_ingest"]()
        self.assertFalse(path.exists())
        self.assertEqual(previous.read_text(),"original evidence")
        self.assertEqual(len(list(self.f.inbox.glob("*.bad"))),2)
        self.assertEqual(self.f.rows("resolver_cases"),[])

    @unittest.skipUnless(SECURE_INBOX_OPEN, 'requires POSIX secure inbox open flags')
    def test_committed_webhook_survives_unlink_failure_without_replay(self):
        from unittest.mock import patch
        event={"id":"alert-1","fingerprint":"fp-1","received":time.time(),"status":"firing","labels":{}}
        path=self.f.inbox/"retry.json"
        path.write_text(json.dumps([event]))
        with patch("pathlib.Path.unlink",side_effect=PermissionError):
            self.env["resolver_ingest"]()
        self.assertTrue(path.exists())
        before=self.f.rows("resolver_journal")
        self.env["resolver_ingest"]()
        self.assertFalse(path.exists())
        self.assertEqual(self.f.rows("resolver_journal"),before)
        self.assertEqual(self.f.case()["generation"],1)

    def test_duplicate_resolved_webhook_does_not_repeat_audit(self):
        stamp=time.time()-10
        self.f.event(received=stamp)
        self.f.event("resolved",received=stamp+1)
        before=self.f.rows("resolver_journal")
        self.f.event("resolved",received=stamp+2)
        self.assertEqual(self.f.rows("resolver_journal"),before)
        self.assertEqual(self.f.case()["last_received"],stamp+2)

    @unittest.skipUnless(hasattr(os, 'mkfifo'), 'requires POSIX FIFO support')
    def test_fifo_inbox_is_quarantined_without_blocking(self):
        path=self.f.inbox/"fifo.json"
        os.mkfifo(path)
        self.env["resolver_ingest"]()
        self.assertFalse(path.exists())
        self.assertTrue(path.with_suffix(".bad").exists())
        self.assertEqual(self.f.rows("resolver_cases"),[])

    @unittest.skipIf(SECURE_INBOX_OPEN, 'exercises platforms without POSIX secure inbox flags')
    def test_inbox_without_secure_open_flags_quarantines_valid_event(self):
        path=self.f.inbox/"unsupported.json"
        content=json.dumps([{"id":"a","fingerprint":"fp","received":time.time(),"status":"firing","labels":{}}]).encode()
        path.write_bytes(content)
        self.env["resolver_ingest"]()
        self.assertFalse(path.exists())
        self.assertEqual(path.with_suffix(".bad").read_bytes(),content)
        self.assertEqual(self.f.rows("resolver_cases"),[])

    @unittest.skipUnless(SECURE_INBOX_OPEN, 'requires POSIX secure inbox open flags')
    def test_negative_event_timestamp_is_rejected(self):
        path=self.f.inbox/"negative.json"
        path.write_text(json.dumps([{"id":"a","fingerprint":"fp","received":-1,"status":"firing","labels":{}}]))
        self.env["resolver_ingest"]()
        self.assertTrue(path.with_suffix(".bad").exists())
        self.assertEqual(self.f.rows("resolver_cases"),[])

    def test_symlink_inbox_is_quarantined_without_reading_target(self):
        target=self.f.inbox/"external.txt"
        target.write_text("unchanged")
        path=self.f.inbox/"link.json"
        try:
            path.symlink_to(target)
        except OSError as exc:
            if getattr(exc, 'winerror', None)==1314:
                self.skipTest('Windows symlink creation requires a privilege or developer mode')
            raise
        self.env["resolver_ingest"]()
        self.assertTrue(path.with_suffix(".bad").is_symlink())
        self.assertEqual(target.read_text(),"unchanged")
        self.assertEqual(self.f.rows("resolver_cases"),[])

    @unittest.skipUnless(SECURE_INBOX_OPEN, 'requires POSIX secure inbox open flags')
    def test_orphan_alias_cannot_be_rebound(self):
        with sqlite3.connect(self.f.db) as db:
            db.execute("INSERT INTO incident_aliases VALUES (?,?)",("orphan","missing"))
        path=self.f.inbox/"orphan.json"
        path.write_text(json.dumps([{"id":"orphan","fingerprint":"fp","received":time.time(),"status":"firing","labels":{}}]))
        self.env["resolver_ingest"]()
        self.assertTrue(path.with_suffix(".bad").exists())
        self.assertEqual(self.f.rows("resolver_cases"),[])
