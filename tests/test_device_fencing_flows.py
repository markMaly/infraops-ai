"""Acceptance scenarios for the transactional reference device, no live IO."""
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock
from cryptography.fernet import Fernet
from resolver.device_fencing import DeviceFence
from resolver.rollback_engine import execute_state_bound_repair
from resolver.rollback_snapshot_store import RollbackSnapshotStore
from resolver.transaction_recovery import reconcile_transaction

class DeviceFencingFlows(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=self.root/"device.sqlite"
        self.device=DeviceFence(self.path)
        self.target="service:dns1"
        self.before={"enabled":False}
        self.after={"enabled":True}
        self.device.provision(self.target,self.before)

    def write(self,token,dispatch,expected=None,desired=None):
        return self.device.compare_and_write(self.target,token,dispatch,self.before if expected is None else expected,self.after if desired is None else desired)

    def test_concurrent_workers_exactly_one_mutation(self):
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda i:self.write(i,format(i,"064x")),range(1,17)))
        self.assertEqual(result.count("applied"),1)
        self.assertTrue(all(x in ("applied","stale","state_conflict") for x in result))
        self.assertEqual(self.device.read(self.target)[1],self.after)

    def test_duplicate_after_restart_and_dispatch_conflict(self):
        self.assertEqual(self.write(5,"a"*64),"applied")
        self.device=DeviceFence(self.path)
        self.assertEqual(self.write(5,"a"*64),"duplicate")
        self.assertEqual(self.write(6,"a"*64),"identity_conflict")
        self.assertEqual(self.write(4,"b"*64,self.after,self.before),"stale")
        self.assertEqual(self.device.receipt("a"*64),{"target":self.target,"token":5,"automatic_replay":False})
        self.assertEqual(self.device.read(self.target),(5,self.after))

    def test_atomic_receipt_failure_leaves_resource_unchanged(self):
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TRIGGER reject_receipt BEFORE INSERT ON device_fence_receipts BEGIN SELECT RAISE(ABORT,'audit failed'); END")
        with self.assertRaises(sqlite3.Error):
            self.write(1,"a"*64)
        self.assertEqual(self.device.read(self.target),(0,self.before))
        self.assertIsNone(self.device.receipt("a"*64))

    def test_stale_rollback_cannot_overwrite_newer_generation(self):
        self.assertEqual(self.write(10,"a"*64),"applied")
        self.assertEqual(self.write(11,"b"*64,self.after,self.before),"applied")
        self.assertEqual(self.write(12,"c"*64),"applied")
        self.assertEqual(self.write(10,"d"*64,self.after,self.before),"stale")
        self.assertEqual(self.device.read(self.target),(12,self.after))

    def test_state_conflict_does_not_consume_token(self):
        self.assertEqual(self.write(4,"a"*64,self.after,self.before),"state_conflict")
        self.assertEqual(self.write(4,"a"*64),"applied")
        self.assertEqual(self.device.read(self.target),(4,self.after))

    def execute(self,apply,restore,health):
        database=self.root/"agent.sqlite"
        store=RollbackSnapshotStore(database,Fernet.generate_key())
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
        checks["emergency_stop"]=False
        result=execute_state_bound_repair(database,"a"*64,"safe",self.target,"sqlite-v1",self.after,lambda:self.device.read(self.target)[1],apply,restore,health,lambda:True,checks,store,lambda:False,accepted_adapters={self.target:"sqlite-v1"})
        return result,database,store

    def test_failed_health_triggers_fenced_compensation(self):
        apply=Mock(side_effect=lambda a,b:self.write(1,"a"*64,a,b)=="applied")
        restore=Mock(side_effect=lambda a,b:self.write(2,"b"*64,a,b)=="applied")
        result,_,_=self.execute(apply,restore,lambda:False)
        self.assertEqual(result,"rolled_back")
        self.assertEqual(self.device.read(self.target),(2,self.before))
        apply.assert_called_once()
        restore.assert_called_once()

    def test_lost_response_reconciles_device_receipt_without_replay(self):
        def lost(a,b):
            self.assertEqual(self.write(1,"a"*64,a,b),"applied")
            raise TimeoutError("response lost after durable commit")
        apply=Mock(side_effect=lost)
        restore=Mock()
        result,database,store=self.execute(apply,restore,Mock())
        self.assertEqual(result,"uncertain")
        self.device=DeviceFence(self.path)
        proof=reconcile_transaction(database,store,"a"*64,self.target,"sqlite-v1",lambda:self.device.read(self.target)[1],lambda:True)
        self.assertEqual(proof["status"],"desired_state_observed")
        self.assertFalse(proof["automatic_replay"])
        self.assertEqual(self.device.receipt("a"*64)["token"],1)
        self.assertEqual(self.write(1,"a"*64),"duplicate")
        apply.assert_called_once()
        restore.assert_not_called()
        self.assertEqual(self.device.read(self.target),(1,self.after))

    def test_invalid_identity_and_token_never_write(self):
        for token in (0,-1,True,2**63):
            with self.assertRaises(ValueError):
                self.write(token,"a"*64)
        with self.assertRaises(ValueError):
            self.write(1,"bad")
        self.assertEqual(self.device.read(self.target),(0,self.before))


    def test_adapter_compensation_and_aba_protection(self):
        from resolver.device_fencing import atomic_resource_adapter
        adapter=atomic_resource_adapter(self.device,self.target,"a"*64,self.after,lambda:{},lambda:False,lambda:True)
        self.assertTrue(adapter["compare_apply"](self.before,self.after))
        self.assertTrue(adapter["compare_restore"](self.after,self.before))
        self.assertEqual(self.device.read(self.target),(2,self.before))
        adapter=atomic_resource_adapter(self.device,self.target,"b"*64,self.after,lambda:{},lambda:False,lambda:True)
        self.assertTrue(adapter["compare_apply"](self.before,self.after))
        self.assertEqual(self.write(4,"c"*64,self.after,self.before),"applied")
        self.assertEqual(self.write(5,"d"*64),"applied")
        self.assertFalse(adapter["compare_restore"](self.after,self.before))
        self.assertEqual(self.device.read(self.target),(5,self.after))

    def test_adapter_forward_aba_denied(self):
        from resolver.device_fencing import atomic_resource_adapter
        adapter=atomic_resource_adapter(self.device,self.target,"a"*64,self.after,lambda:{},lambda:True,lambda:True)
        self.assertEqual(self.write(1,"c"*64),"applied")
        self.assertEqual(self.write(2,"d"*64,self.after,self.before),"applied")
        self.assertFalse(adapter["compare_apply"](self.before,self.after))
        self.assertEqual(self.device.read(self.target),(2,self.before))


    def test_adapter_freezes_desired_state(self):
        from resolver.device_fencing import atomic_resource_adapter
        desired={"enabled":True}
        adapter=atomic_resource_adapter(self.device,self.target,"a"*64,desired,lambda:{},lambda:True,lambda:True)
        desired["enabled"]=False
        self.assertEqual(adapter["desired"],self.after)
        self.assertTrue(adapter["compare_apply"](self.before,self.after))
        self.assertIs(adapter["verify"](),True)
        self.assertTrue(adapter["compare_restore"](self.after,self.before))
        self.assertIs(adapter["verify_restore"](),True)

    def test_aba_during_health_check_invalidates_verification(self):
        from resolver.device_fencing import atomic_resource_adapter
        def health():
            self.assertEqual(self.write(2,"c"*64,self.after,self.before),"applied")
            self.assertEqual(self.write(3,"d"*64),"applied")
            return True
        adapter=atomic_resource_adapter(self.device,self.target,"a"*64,self.after,lambda:{},health,lambda:True)
        self.assertTrue(adapter["compare_apply"](self.before,self.after))
        self.assertIsNone(adapter["verify"]())
        self.assertFalse(adapter["compare_restore"](self.after,self.before))
        self.assertEqual(self.device.read(self.target),(3,self.after))
