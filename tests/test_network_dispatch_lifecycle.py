"""Exercise network dispatch lifecycle with the real runtime and simulated RPC."""
import json
import time
import unittest
from unittest.mock import Mock
import test_upgrade_v232 as legacy
from resolver.network_auto import network_target_key

class NetworkDispatchTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.env=self.f.env
        self.f.event()
        self.f.phase("resolving")
        self.target={"device":"sw","interface":"ether5","probe":"endpoint","instance":"sw:1","topology_target":"port5"}
        self.env["network_target_key"]=network_target_key
        self.env["resolver_network_auto_target"]=lambda labels:self.target
        self.env["resolver_network_auto_impact"]=lambda target:True
        self.env["resolver_settings"]=lambda:{"auto_mode":"full","emergency_stop":False,"verify_seconds":180}
        self.env["network_auto_observe"]=Mock(return_value={"status":"repair_candidate","object_id":"*A"})
        self.env["application_health"]=Mock()
        self.env["device_rpc"]=Mock(side_effect=lambda q:{"status":"executed","id":q["dispatch_id"]})
        self.c=self.f.case()
        self.c["event"]=json.dumps({"labels":{}})
        self.live=dict(self.c)
        self.env["resolver_case"]=lambda ident:dict(self.live)
        self.env["resolver_reserve_target"]=Mock(return_value=True)
        self.env["resolver_move"]=Mock(side_effect=self.move)
    def move(self,ident,generation,phase,detail,**values):
        self.live.update(phase=phase,**values)
        return True
    def tick(self):
        self.env["resolver_network_auto_tick"](self.c,self.target,self.env["resolver_settings"]())
    def test_valid_dispatch(self):
        self.tick()
        self.env["device_rpc"].assert_called_once()
        self.assertEqual(self.live["phase"],"verifying")
    def test_changed_phase_after_reservation(self):
        def changed(ident,generation,phase,detail,**values):
            self.move(ident,generation,phase,detail,**values)
            if phase=="dispatching":
                self.live["phase"]="escalated"
            return True
        self.env["resolver_move"].side_effect=changed
        self.tick()
        self.env["device_rpc"].assert_not_called()
    def test_changed_object_or_health_blocks_write(self):
        self.env["network_auto_observe"].side_effect=[{"status":"repair_candidate","object_id":"*A"},{"status":"repair_candidate","object_id":"*B"}]
        self.tick()
        self.env["device_rpc"].assert_not_called()
        self.assertEqual(self.live["phase"],"escalated")
    def test_changed_phase_during_final_observation(self):
        def observe(*args):
            if self.live["phase"]=="dispatching":
                self.live["phase"]="resolved"
            return {"status":"repair_candidate","object_id":"*A"}
        self.env["network_auto_observe"].side_effect=observe
        self.tick()
        self.env["device_rpc"].assert_not_called()
