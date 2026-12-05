"""Offline fault injection across real durable repair transaction boundaries."""
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import Mock,patch
from cryptography.fernet import Fernet
from resolver.repair_transaction import execute_repair_transaction
from resolver.rollback_engine import capture_rollback
from resolver.rollback_snapshot_store import RollbackSnapshotStore
from resolver.transaction_recovery import reconcile_transaction

class SimulatedProcessDeath(BaseException):
    pass

class CoreResilienceFlows(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"ledger"
        self.store=RollbackSnapshotStore(self.db,Fernet.generate_key())
        self.state={"enabled":False}
        self.snapshot=capture_rollback("device","v1",lambda:dict(self.state),{"enabled":True})
        self.gates=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available","rollback_ready"),True)
        self.gates["emergency_stop"]=False

    def execute(self,apply,verify=lambda:True,rollback=lambda:True,stop=lambda:False,**kwargs):
        return execute_repair_transaction(self.db,"flow","safe",{"kind":"write","rollback_tested":True},self.gates,apply,verify,rollback,lambda:True,stop,**kwargs)

    def state_in_ledger(self):
        with sqlite3.connect(self.db) as db:
            return db.execute("SELECT state FROM repair_transactions WHERE dispatch_id='flow'").fetchone()[0]

    def test_process_death_after_write_is_not_replayed(self):
        def die():
            self.state["enabled"]=True
            raise SimulatedProcessDeath()
        with self.assertRaises(SimulatedProcessDeath):
            self.execute(die,snapshot_store=self.store,snapshot=self.snapshot)
        self.assertEqual(self.state_in_ledger(),"applying")
        retry=Mock()
        self.assertEqual(self.execute(retry),"duplicate")
        retry.assert_not_called()
        result=reconcile_transaction(self.db,self.store,"flow","device","v1",lambda:dict(self.state),lambda:True)
        self.assertEqual(result["status"],"desired_state_observed")
        self.assertFalse(result["automatic_replay"])

    def test_database_full_after_write_retains_ambiguous_boundary(self):
        original=sqlite3.connect
        def apply():
            self.state["enabled"]=True
            return True
        count=0
        def connect(*args,**kwargs):
            nonlocal count
            count+=1
            if count==3:
                raise sqlite3.OperationalError("database or disk is full")
            return original(*args,**kwargs)
        with patch("resolver.repair_transaction.sqlite3.connect",side_effect=connect):
            with self.assertRaises(sqlite3.OperationalError):
                self.execute(apply)
        self.assertEqual(self.state_in_ledger(),"applying")
        retry=Mock()
        self.assertEqual(self.execute(retry),"duplicate")
        retry.assert_not_called()

    def test_stop_during_operation_blocks_compensation(self):
        halted=False
        def apply():
            nonlocal halted
            halted=True
            return True
        rollback=Mock()
        self.assertEqual(self.execute(apply,lambda:False,rollback,lambda:halted),"verification_failed")
        rollback.assert_not_called()

    def test_failed_rollback_is_quarantined_without_replay(self):
        rollback=Mock(side_effect=TimeoutError)
        self.assertEqual(self.execute(lambda:True,lambda:False,rollback),"rollback_uncertain")
        self.assertEqual(self.state_in_ledger(),"rollback_uncertain")
        retry=Mock()
        self.assertEqual(self.execute(retry),"duplicate")
        retry.assert_not_called()

    def test_network_loss_after_change_is_ambiguous(self):
        def apply():
            self.state["enabled"]=True
            raise ConnectionError()
        rollback=Mock()
        self.assertEqual(self.execute(apply,rollback=rollback),"uncertain")
        rollback.assert_not_called()
        self.assertTrue(self.state["enabled"])

    def test_concurrent_duplicate_dispatch_has_single_writer(self):
        apply=Mock(return_value=True)
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(lambda _:self.execute(apply),range(32)))
        self.assertEqual(result.count("verified"),1)
        self.assertEqual(result.count("duplicate"),31)
        apply.assert_called_once()

    def test_missing_authentication_and_topology_evidence_deny_write(self):
        for gate in ("target_authorized","management_access_preserved","preconditions_passed","verification_available"):
            with self.subTest(gate=gate):
                self.gates[gate]=False
                apply=Mock()
                self.assertEqual(self.execute(apply),"blocked")
                apply.assert_not_called()
                self.gates[gate]=True
