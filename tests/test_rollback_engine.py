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
