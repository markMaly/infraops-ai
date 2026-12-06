import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.forward_recovery import forward_recovery_tick

class ForwardRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"sequence.sqlite"
        self.id="a"*64
        self.state={"dns1":"stopped","dns2":"stopped"}
        self.adapters={}
        for name in self.state:
            def start(dispatch,n=name):
                self.state[n]="healthy"
                return True
            self.adapters[name]={"observe":Mock(side_effect=lambda n=name:self.state[n]),"start":Mock(side_effect=start),"verify":Mock(return_value=True),"accepted":Mock(return_value=True)}
        self.admission=Mock(return_value=True)
    def tick(self):
        return forward_recovery_tick(self.db,self.id,"dns-redundancy-v1",self.adapters,self.admission)
    def test_order_and_no_replay_after_completion(self):
        self.assertEqual(self.tick(),"pending")
        self.adapters["dns2"]["start"].assert_not_called()
        self.assertEqual(self.tick(),"completed")
        self.assertEqual(self.tick(),"completed")
        for a in self.adapters.values():
            a["start"].assert_called_once()
            a["verify"].assert_called_once()
    def test_dependency_loss_blocks_second_write(self):
        self.assertEqual(self.tick(),"pending")
        self.state["dns1"]="stopped"
        self.assertEqual(self.tick(),"waiting_dependency")
        self.adapters["dns2"]["start"].assert_not_called()
    def test_failed_second_step_preserves_first_service(self):
        self.assertEqual(self.tick(),"pending")
        self.adapters["dns2"]["verify"].return_value=False
        self.assertEqual(self.tick(),"uncertain")
        self.assertEqual(self.tick(),"uncertain")
        self.assertEqual(self.state["dns1"],"healthy")
        self.adapters["dns1"]["start"].assert_called_once()
        self.adapters["dns2"]["start"].assert_called_once()
    def test_lost_response_never_replayed(self):
        self.adapters["dns1"]["start"].side_effect=TimeoutError
        self.assertEqual(self.tick(),"uncertain")
        self.assertEqual(self.tick(),"uncertain")
        self.adapters["dns1"]["start"].assert_called_once()
        self.adapters["dns2"]["start"].assert_not_called()
    def test_already_healthy_service_not_started(self):
        self.state["dns1"]="healthy"
        self.assertEqual(self.tick(),"pending")
        self.adapters["dns1"]["start"].assert_not_called()
        self.assertEqual(self.tick(),"completed")
    def test_unaccepted_adapter_blocks_entire_sequence(self):
        self.adapters["dns2"]["accepted"].return_value=False
        self.assertEqual(self.tick(),"blocked")
        self.adapters["dns1"]["start"].assert_not_called()
    def test_stop_after_claim_prevents_write(self):
        self.admission.side_effect=[True,True,False]
        self.assertEqual(self.tick(),"blocked")
        self.adapters["dns1"]["start"].assert_not_called()


    def test_second_sequence_blocked_until_first_completes(self):
        self.assertEqual(self.tick(),"pending")
        other="b"*64
        self.assertEqual(forward_recovery_tick(self.db,other,"dns-redundancy-v1",self.adapters,self.admission),"busy")
        self.assertEqual(self.tick(),"completed")
        self.assertEqual(forward_recovery_tick(self.db,other,"dns-redundancy-v1",self.adapters,self.admission),"pending")

    def test_shared_single_target_and_multi_gate_block_forward(self):
        import sqlite3
        from resolver.recovery_orchestration import recovery_reservation_schema
        with sqlite3.connect(self.db) as db:
            recovery_reservation_schema(db)
            db.execute("INSERT INTO recovery_reservations VALUES ('service:dns1','case',1,?,1,'quarantined')",("c"*64,))
        self.assertEqual(self.tick(),"busy")
        with sqlite3.connect(self.db) as db:
            db.execute("DELETE FROM recovery_reservations")
            db.execute("INSERT INTO recovery_multi_gate VALUES (1,?,'case',1,1)",("d"*64,))
        self.assertEqual(self.tick(),"busy")
        self.adapters["dns1"]["start"].assert_not_called()

    def test_forward_quarantine_blocks_single_target_reservation(self):
        import sqlite3
        from resolver.recovery_orchestration import reserve_recovery_target
        from resolver.executor_guard import forward_recovery_quarantine
        self.assertEqual(self.tick(),"pending")
        with sqlite3.connect(self.db) as db:
            self.assertTrue(forward_recovery_quarantine(db))
        self.assertEqual(reserve_recovery_target(self.db,"service:dns2","case",1,"c"*64),"busy")
        self.assertEqual(self.tick(),"completed")
        with sqlite3.connect(self.db) as db:
            self.assertFalse(forward_recovery_quarantine(db))

    def test_uncertain_forward_quarantine_blocks_new_writes(self):
        import sqlite3
        from resolver.executor_guard import forward_recovery_quarantine
        self.adapters["dns1"]["start"].side_effect=TimeoutError
        self.assertEqual(self.tick(),"uncertain")
        with sqlite3.connect(self.db) as db:
            self.assertTrue(forward_recovery_quarantine(db))
        self.assertEqual(forward_recovery_tick(self.db,"b"*64,"dns-redundancy-v1",self.adapters,self.admission),"busy")
        self.adapters["dns1"]["start"].assert_called_once()
