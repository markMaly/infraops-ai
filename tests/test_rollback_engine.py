import unittest
from unittest.mock import Mock
from resolver.rollback_engine import capture_rollback,guarded_rollback

class RollbackTests(unittest.TestCase):
    def setUp(self):
        self.state={"enabled":False}
        self.read=lambda:dict(self.state)
        self.snapshot=capture_rollback("test-device","v1",self.read,{"enabled":True})
        self.state["enabled"]=True
        def restore(expected,before):
            if self.state!=expected:
                return False
            self.state=dict(before)
            return True
        self.restore=Mock(side_effect=restore)
    def run_rollback(self,stop=lambda:False,target="test-device"):
        return guarded_rollback(self.snapshot,target,"v1",self.read,self.restore,stop)
    def test_restore_and_verify(self):
        self.assertEqual(self.run_rollback(),"rolled_back")
        self.assertEqual(self.state,{"enabled":False})
        self.assertEqual(self.run_rollback(),"already_restored")
        self.restore.assert_called_once()
    def test_conflict_stop_and_identity(self):
        self.assertEqual(self.run_rollback(target="other"),"identity_mismatch")
        self.assertEqual(self.run_rollback(stop=lambda:True),"blocked")
        self.state={"enabled":True,"unexpected":1}
        self.assertEqual(self.run_rollback(),"conflicting_state")
        self.restore.assert_not_called()
    def test_ambiguous_restore(self):
        self.restore.side_effect=TimeoutError
        self.assertEqual(self.run_rollback(),"rollback_uncertain")
        self.restore.assert_called_once()
    def test_noop_and_schema_rejected(self):
        with self.assertRaises(ValueError):
            capture_rollback("test","v1",self.read,{"enabled":True})
        with self.assertRaises(ValueError):
            capture_rollback("test","v1",self.read,{"other":True})
    def test_restore_requires_actual_verification(self):
        self.restore.side_effect=None
        self.restore.return_value=True
        self.assertEqual(self.run_rollback(),"rollback_unverified")


class StateBoundRepairTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        from cryptography.fernet import Fernet
        from resolver.rollback_snapshot_store import RollbackSnapshotStore
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.store=RollbackSnapshotStore(self.db,Fernet.generate_key())
        self.state={"enabled":False}
        self.checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
        self.checks["emergency_stop"]=False
        def compare(expected,desired):
            if self.state!=expected:
                return False
            self.state=dict(desired)
            return True
        self.apply=Mock(side_effect=compare)
        self.restore=Mock(side_effect=compare)
    def execute(self,health,restored=lambda:True):
        from resolver.rollback_engine import execute_state_bound_repair
        return execute_state_bound_repair(self.db,"id","safe","device","v1",{"enabled":True},lambda:dict(self.state),self.apply,self.restore,health,restored,self.checks,self.store,lambda:False,accepted_adapters={'device':'v1'})
    def test_verified(self):
        self.assertEqual(self.execute(lambda:True),"verified")
        self.restore.assert_not_called()
    def test_failed_health_restores_authenticated_baseline(self):
        self.assertEqual(self.execute(lambda:False),"rolled_back")
        self.assertEqual(self.state,{"enabled":False})
        self.restore.assert_called_once()
    def test_unknown_health_never_restores(self):
        self.assertEqual(self.execute(lambda:None),"verification_unknown")
        self.restore.assert_not_called()
    def test_external_change_blocks_restore(self):
        def health():
            self.state={"enabled":True,"external":True}
            return False
        self.assertEqual(self.execute(health),"rollback_uncertain")
        self.restore.assert_not_called()
    def test_restored_health_required(self):
        self.assertEqual(self.execute(lambda:False,lambda:False),"rollback_unverified")

    def test_unaccepted_adapter_never_writes(self):
        from resolver.rollback_engine import execute_state_bound_repair
        self.assertEqual(execute_state_bound_repair(self.db,"id","safe","device","v1",{"enabled":True},lambda:dict(self.state),self.apply,self.restore,lambda:True,lambda:True,self.checks,self.store,lambda:False,accepted_adapters={"device":"v2"}),"blocked")
        self.apply.assert_not_called()


    def test_policy_revoked_after_snapshot_blocks_forward_write(self):
        from resolver.rollback_engine import execute_state_bound_repair
        from resolver.rollback_snapshot_store import RollbackSnapshotStore
        original=self.store.save
        def save(dispatch,snapshot):
            original(dispatch,snapshot)
            self.checks["target_authorized"]=False
        self.store.save=save
        health=Mock(return_value=True)
        result=execute_state_bound_repair(self.db,"id","safe","device","v1",{"enabled":True},lambda:dict(self.state),self.apply,self.restore,health,lambda:True,lambda:dict(self.checks),self.store,lambda:False,accepted_adapters={"device":"v1"})
        self.assertEqual(result,"blocked")
        self.apply.assert_not_called()
        self.restore.assert_not_called()
        health.assert_not_called()
        self.assertEqual(self.state,{"enabled":False})


    def test_revoked_authority_before_rollback_quarantines(self):
        def health():
            self.checks["target_authorized"]=False
            return False
        self.assertEqual(self.execute(health),"rollback_uncertain")
        self.restore.assert_not_called()
        self.assertEqual(self.state,{"enabled":True})
