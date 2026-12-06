import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.repair_transaction import execute_repair_transaction
from resolver.rollback_engine import capture_rollback,guarded_rollback
from resolver.rollback_snapshot_store import RollbackSnapshotStore
from cryptography.fernet import Fernet

class FailureMatrixTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.gates=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
        self.gates["emergency_stop"]=False
        self.op={"kind":"write","rollback_tested":True}
    def test_every_gate_rejects_without_write(self):
        for gate in self.gates:
            with self.subTest(gate=gate):
                checks=dict(self.gates)
                checks[gate]=None
                apply=Mock()
                self.assertEqual(execute_repair_transaction(self.db,gate,"safe",self.op,checks,apply,Mock(),Mock(),Mock(),lambda:False),"blocked")
                apply.assert_not_called()
    def test_failure_matrix(self):
        scenarios=[
            ("apply_false",False,True,True,True,"uncertain",False),
            ("verify_unknown",True,None,True,True,"verification_unknown",False),
            ("verify_exception",True,TimeoutError(),True,True,"verification_unknown",False),
            ("rollback_false",True,False,False,True,"rollback_uncertain",True),
            ("rollback_exception",True,False,TimeoutError(),True,"rollback_uncertain",True),
            ("rollback_unverified",True,False,True,False,"rollback_unverified",True),
            ("rollback_verified",True,False,True,True,"rolled_back",True),
        ]
        for name,a,v,r,p,expected,called in scenarios:
            with self.subTest(name=name):
                def callback(value):
                    return Mock(side_effect=value) if isinstance(value,Exception) else Mock(return_value=value)
                rollback=callback(r)
                status=execute_repair_transaction(self.db,name,"safe",self.op,self.gates,callback(a),callback(v),rollback,callback(p),lambda:False)
                self.assertEqual(status,expected)
                self.assertEqual(rollback.called,called)
    def test_stop_after_claim_and_before_rollback(self):
        apply=Mock(return_value=True)
        self.assertEqual(execute_repair_transaction(self.db,"stop1","safe",self.op,self.gates,apply,Mock(),Mock(),Mock(),Mock(side_effect=[False,True])),"blocked")
        apply.assert_not_called()
        rollback=Mock()
        stopped=False
        def fail_health():
            nonlocal stopped
            stopped=True
            return False
        self.assertEqual(execute_repair_transaction(self.db,"stop2","safe",self.op,self.gates,apply,fail_health,rollback,Mock(),lambda:stopped),"verification_failed")
        apply.assert_called_once()
        rollback.assert_not_called()
    def test_snapshot_roundtrip_before_write(self):
        snap=capture_rollback("device","v1",lambda:{"x":False},{"x":True})
        store=RollbackSnapshotStore(self.db,Fernet.generate_key())
        def apply():
            self.assertEqual(store.load("snap","device","v1"),snap)
            return True
        self.assertEqual(execute_repair_transaction(self.db,"snap","full",self.op,self.gates,apply,lambda:True,stop=lambda:False,snapshot_store=store,snapshot=snap),"verified")
    def test_rollback_precheck_and_postcheck_exceptions(self):
        snap=capture_rollback("device","v1",lambda:{"x":False},{"x":True})
        restore=Mock(return_value=True)
        self.assertEqual(guarded_rollback(snap,"device","v1",Mock(side_effect=OSError),restore,lambda:False),"precheck_unavailable")
        restore.assert_not_called()
        self.assertEqual(guarded_rollback(snap,"device","v1",Mock(side_effect=[{"x":True},OSError()]),restore,lambda:False),"rollback_unverified")

    def test_stop_after_applying_journal(self):
        apply=Mock()
        status=execute_repair_transaction(self.db,"late-stop","safe",self.op,self.gates,apply,Mock(),Mock(),Mock(),Mock(side_effect=[False,False,True]))
        self.assertEqual(status,"blocked")
        apply.assert_not_called()
    def test_stop_probe_exception_blocks(self):
        apply=Mock()
        self.assertEqual(execute_repair_transaction(self.db,"stop-error","safe",self.op,self.gates,apply,Mock(),Mock(),Mock(),Mock(side_effect=OSError)),"blocked")
        apply.assert_not_called()
    def test_stop_after_rollback_journal(self):
        rollback=Mock()
        status=execute_repair_transaction(self.db,"late-rollback-stop","safe",self.op,self.gates,lambda:True,lambda:False,rollback,Mock(),Mock(side_effect=[False,False,False,False,True]))
        self.assertEqual(status,"verification_failed")
        rollback.assert_not_called()
