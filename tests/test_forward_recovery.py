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
    def test_dns_peer_loss_does_not_block_secondary_start(self):
        self.assertEqual(self.tick(),"pending")
        self.state["dns1"]="stopped"
        self.assertEqual(self.tick(),"completed")
        self.adapters["dns2"]["start"].assert_called_once()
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


class PhysicalForwardRecoveryTests(unittest.TestCase):
    def setUp(self):
        import sqlite3
        import json
        from resolver.recovery_scenarios import recovery_scenario
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"agent.sqlite"
        self.id="a"*64
        self.contract=recovery_scenario("dns-redundancy-v1")["contract_sha256"]
        self.physical={"dns1":"service:dns1","dns2":"service:dns2"}
        self.state=dict.fromkeys(self.physical,"stopped")
        self.admission=Mock(return_value=True)
        self.adapters={}
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_cases (id TEXT PRIMARY KEY,generation INTEGER,phase TEXT,grafana TEXT,attempts INTEGER,operation TEXT)")
            db.execute("INSERT INTO resolver_cases VALUES ('case',1,'dispatching','firing',1,NULL)")
            db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY,data TEXT)")
            db.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"auto_mode":"full","emergency_stop":False}),))
        for name in self.physical:
            def start(dispatch,n=name):
                self.state[n]="healthy"
                return True
            self.adapters[name]={"observe":Mock(side_effect=lambda n=name:self.state[n]),"start":Mock(side_effect=start),"verify":Mock(return_value=True),"accepted":Mock(return_value=True)}
        self.ack=Mock(side_effect=lambda target,dispatch:{"status":"application_verified","target":target,"dispatch_id":dispatch})

    def tick(self):
        return forward_recovery_tick(self.db,self.id,"dns-redundancy-v1",self.adapters,self.admission,physical_targets=self.physical,incident="case",generation=1)

    def finalize(self):
        from resolver.forward_recovery import forward_finalize
        return forward_finalize(self.db,self.id,"case",1,self.contract,self.physical,lambda name:self.state[name],self.admission,self.ack)

    def gate(self):
        import sqlite3
        from resolver.executor_guard import forward_recovery_quarantine
        with sqlite3.connect(self.db) as db:
            return forward_recovery_quarantine(db)

    def reach_terminal(self):
        self.assertEqual(self.tick(),"pending")
        self.assertEqual(self.tick(),"terminal_review")
        self.assertTrue(self.gate())

    def test_exact_ack_releases_gate_only_after_all_targets_healthy(self):
        self.reach_terminal()
        self.assertEqual(self.finalize(),"completed")
        self.assertEqual(self.ack.call_count,2)
        self.assertFalse(self.gate())
        self.assertEqual(self.tick(),"completed")
        for a in self.adapters.values():
            a["start"].assert_called_once()

    def test_mismatched_ack_keeps_gate_and_never_replays_start(self):
        self.reach_terminal()
        self.ack.side_effect=lambda target,dispatch:{"status":"application_verified","target":"service:wrong","dispatch_id":dispatch}
        self.assertEqual(self.finalize(),"waiting_ack")
        self.assertTrue(self.gate())
        self.assertEqual(self.tick(),"terminal_review")
        for a in self.adapters.values():
            a["start"].assert_called_once()

    def test_health_loss_during_ack_keeps_gate(self):
        self.reach_terminal()
        def ack(target,dispatch):
            self.state["dns1"]="stopped"
            return {"status":"application_verified","target":target,"dispatch_id":dispatch}
        self.ack.side_effect=ack
        self.assertEqual(self.finalize(),"waiting_health")
        self.assertTrue(self.gate())

    def test_generation_change_denies_finalization(self):
        import sqlite3
        self.reach_terminal()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_cases SET generation=2")
        self.assertEqual(self.finalize(),"waiting_health")
        self.assertTrue(self.gate())
        self.ack.assert_not_called()

    def test_healthy_observations_do_not_create_write_ack(self):
        self.state.update(dns1="healthy",dns2="healthy")
        self.reach_terminal()
        self.assertEqual(self.finalize(),"completed")
        self.ack.assert_not_called()
        for a in self.adapters.values():
            a["start"].assert_not_called()
