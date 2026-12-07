import unittest
from unittest.mock import Mock

from resolver.rollback_engine import execute_state_bound_repair
from test_rollback_engine import StateBoundRepairTests as RepairFixture


class RollbackAdmissionTests(unittest.TestCase):
    def setUp(self):
        fixture=RepairFixture("test_verified")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.f=fixture

    def test_revocation_during_state_read_prevents_write(self):
        reads=0
        def read():
            nonlocal reads
            reads+=1
            if reads>=2:
                self.f.checks["target_authorized"]=False
            return dict(self.f.state)
        health=Mock(return_value=True)
        result=execute_state_bound_repair(
            self.f.db,"id","safe","device","v1",{"enabled":True},
            read,self.f.apply,self.f.restore,health,lambda:True,
            lambda:dict(self.f.checks),self.f.store,lambda:False,
            accepted_adapters={"device":"v1"})
        self.assertIn(result,("blocked","write_uncertain"))
        self.assertGreaterEqual(reads,2)
        self.f.apply.assert_not_called()
        self.f.restore.assert_not_called()
        health.assert_not_called()
        self.assertEqual(self.f.state,{"enabled":False})
