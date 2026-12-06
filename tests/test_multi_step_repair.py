import tempfile
import unittest
from pathlib import Path
from cryptography.fernet import Fernet
from resolver.rollback_snapshot_store import RollbackSnapshotStore
from resolver.multi_step_repair import multi_step_repair,multi_repair_inventory

class MultiStepTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.store=RollbackSnapshotStore(self.db,Fernet.generate_key())
        self.state={"one":False,"two":False}
        self.calls=[]
        self.registry={}
        self.stop=lambda:False
        for key in self.state:
            def read(k=key):
                return {"enabled":self.state[k]}
            def apply(before,after,k=key):
                self.calls.append(("apply",k))
                if self.state[k]!=before["enabled"]:
                    return False
                self.state[k]=after["enabled"]
                return True
            def restore(before,after,k=key):
                self.calls.append(("restore",k))
                if self.state[k]!=before["enabled"]:
                    return False
                self.state[k]=after["enabled"]
                return True
            checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
            checks["emergency_stop"]=False
            self.registry[key]={"target":key,"version":"v1","rollback_tested":True,"read":read,"compare_apply":apply,"compare_restore":restore,"verify":lambda:True,"verify_restore":lambda k=key:not self.state[k],"checks":lambda c=checks:dict(c),"desired":{"enabled":True}}
    def run_plan(self,plan="a"*64):
        return multi_step_repair(self.db,plan,["one","two"],self.registry,self.store,self.stop)
    def test_success_and_dedup(self):
        self.assertEqual(self.run_plan(),"verified")
        self.assertEqual(self.calls,[("apply","one"),("apply","two")])
        self.assertEqual(self.run_plan(),"duplicate")
        self.assertFalse(multi_repair_inventory(self.db)[0]["requires_review"])
    def test_failed_second_verification_reverse_rollback(self):
        self.registry["two"]["verify"]=lambda:False
        self.assertEqual(self.run_plan(),"rolled_back")
        self.assertEqual(self.calls,[("apply","one"),("apply","two"),("restore","two"),("restore","one")])
        self.assertEqual(self.state,{"one":False,"two":False})
    def test_second_write_ambiguous_never_rolls_back(self):
        def fail(*args):
            raise TimeoutError
        self.registry["two"]["compare_apply"]=fail
        self.assertEqual(self.run_plan(),"write_uncertain")
        self.assertEqual(self.calls,[("apply","one")])
        self.assertEqual(self.run_plan("b"*64),"target_reserved")
        self.assertTrue(multi_repair_inventory(self.db)[0]["requires_review"])
    def test_preflight_failure_compensates_previous(self):
        self.registry["two"]["checks"]=lambda:{}
        self.assertEqual(self.run_plan(),"rolled_back")
        self.assertEqual(self.calls,[("apply","one"),("restore","one")])
    def test_unknown_verification_quarantines(self):
        self.registry["two"]["verify"]=lambda:None
        self.assertEqual(self.run_plan(),"verification_unknown")
        self.assertNotIn(("restore","one"),self.calls)
    def test_rollback_conflict_preserves_external_state(self):
        def failed():
            self.state["two"]="external"
            return False
        self.registry["two"]["verify"]=failed
        self.assertEqual(self.run_plan(),"rollback_unverified")
        self.assertEqual(self.state["two"],"external")
        self.assertNotIn(("restore","one"),self.calls)
    def test_unregistered_or_untested_blocked(self):
        self.registry["two"]["rollback_tested"]=False
        self.assertEqual(self.run_plan(),"blocked")
        self.assertEqual(self.calls,[])
    def test_stop_before_plan(self):
        self.stop=lambda:True
        self.assertEqual(self.run_plan(),"blocked")
        self.assertEqual(self.calls,[])
    def test_final_health_regression(self):
        outcomes=iter([True,False])
        self.registry["one"]["verify"]=lambda:next(outcomes)
        self.assertEqual(self.run_plan(),"rolled_back")
        self.assertEqual(self.calls[-2:],[("restore","two"),("restore","one")])


    def test_stop_after_durable_boundary_prevents_write(self):
        import sqlite3
        from contextlib import closing
        def stop():
            with closing(sqlite3.connect(self.db)) as db:
                exists=db.execute("SELECT 1 FROM sqlite_master WHERE name='multi_repair_events'").fetchone()
                if not exists:
                    return False
                return bool(db.execute("SELECT 1 FROM multi_repair_events WHERE state='applying'").fetchone())
        self.stop=stop
        self.assertEqual(self.run_plan(),"stopped")
        self.assertEqual(self.calls,[])

    def test_rollback_requires_authenticated_snapshot(self):
        original=self.store.load
        def fail_verification():
            self.store.load=lambda *args: (_ for _ in ()).throw(ValueError("invalid snapshot"))
            return False
        self.registry["two"]["verify"]=fail_verification
        try:
            self.assertEqual(self.run_plan(),"rollback_uncertain")
            self.assertEqual(self.calls,[("apply","one"),("apply","two")])
            self.assertEqual(self.run_plan("b"*64),"target_reserved")
        finally:
            self.store.load=original

    def test_compensation_requires_final_health_for_every_restored_target(self):
        original=self.registry["one"]["compare_restore"]
        def restore(before,after):
            result=original(before,after)
            self.state["two"]="external"
            return result
        self.registry["one"]["compare_restore"]=restore
        self.registry["two"]["verify"]=lambda:False
        self.assertEqual(self.run_plan(),"rollback_unverified")
        self.assertEqual(self.run_plan("b"*64),"target_reserved")
        self.assertTrue(multi_repair_inventory(self.db)[0]["requires_review"])


    def test_revoked_authority_blocks_compensation(self):
        evidence=self.registry["two"]["checks"]()
        self.registry["two"]["checks"]=lambda:dict(evidence)
        def revoke():
            evidence["target_authorized"]=False
            return False
        self.registry["two"]["verify"]=revoke
        self.assertEqual(self.run_plan(),"rollback_blocked")
        self.assertEqual(self.calls,[("apply","one"),("apply","two")])
        self.assertEqual(self.run_plan("b"*64),"target_reserved")


    def test_interrupted_plan_reconciles_without_replay(self):
        import sqlite3
        from resolver.multi_step_repair import reconcile_multi_repair
        def lost(before,after):
            self.state["two"]=after["enabled"]
            raise TimeoutError("response lost")
        self.registry["two"]["compare_apply"]=lost
        self.assertEqual(self.run_plan(),"write_uncertain")
        calls=list(self.calls)
        for _ in range(2):
            proof=reconcile_multi_repair(self.db,"a"*64,self.registry,self.store,lambda:True)
            self.assertEqual(proof["status"],"observed")
            self.assertFalse(proof["automatic_replay"])
            self.assertEqual([s["observation"] for s in proof["steps"]],["desired_state_observed","desired_state_observed"])
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM multi_repair_reconciliation").fetchone()[0],1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM multi_repair_targets").fetchone()[0],2)
        self.assertEqual(self.calls,calls)
        self.assertEqual(self.run_plan("b"*64),"target_reserved")

    def test_reconciliation_requires_quiescence_and_matching_reservation(self):
        import sqlite3
        from resolver.multi_step_repair import reconcile_multi_repair
        self.registry["two"]["verify"]=lambda:None
        self.assertEqual(self.run_plan(),"verification_unknown")
        self.assertEqual(reconcile_multi_repair(self.db,"a"*64,self.registry,self.store,lambda:False)["status"],"executor_not_quiescent")
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM multi_repair_targets WHERE target='two'")
        self.assertEqual(reconcile_multi_repair(self.db,"a"*64,self.registry,self.store,lambda:True)["status"],"reservation_changed")

    def test_plan_cas_prevents_overwriting_external_disposition(self):
        import sqlite3
        def health():
            with sqlite3.connect(self.db) as db:
                db.execute("UPDATE multi_repair_plans SET state='operator_closed'")
            return True
        self.registry["one"]["verify"]=health
        with self.assertRaises(RuntimeError):
            self.run_plan()
        self.assertEqual(self.calls,[("apply","one")])
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT state FROM multi_repair_plans").fetchone()[0],"operator_closed")
            self.assertEqual(db.execute("SELECT COUNT(*) FROM multi_repair_targets").fetchone()[0],2)


    def test_dependency_order_rejected_before_claim(self):
        self.registry["one"]["depends_on"]=["two"]
        self.assertEqual(self.run_plan(),"blocked")
        self.assertEqual(self.calls,[])

    def test_atomic_resource_runbook_compensates_in_reverse_order(self):
        from resolver.device_fencing import DeviceFence,atomic_resource_runbook
        fence=DeviceFence(self.db.parent/"resources.sqlite")
        specs={}
        for key in ("one","two"):
            fence.provision(key,{"enabled":False})
            specs[key]={"target":key,"desired":{"enabled":True},
                        "checks":self.registry[key]["checks"],
                        "verify":lambda k=key:k=="one",
                        "verify_restore":lambda k=key:fence.read(k)[1]=={"enabled":False},
                        "depends_on":[] if key=="one" else ["one"]}
        registry=atomic_resource_runbook(fence,"a"*64,specs,["one","two"])
        self.assertEqual(multi_step_repair(self.db,"a"*64,["one","two"],registry,self.store,self.stop),"rolled_back")
        self.assertEqual(fence.read("one"),(2,{"enabled":False}))
        self.assertEqual(fence.read("two"),(2,{"enabled":False}))
        with self.assertRaises(ValueError):
            atomic_resource_runbook(fence,"b"*64,specs,["two","one"])
