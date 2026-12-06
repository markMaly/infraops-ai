import hashlib
import json
import math
import sqlite3
import tempfile
import time
import uuid
import unittest
from pathlib import Path
from unittest.mock import Mock
from resolver.forward_recovery import forward_recovery_tick,forward_finalize,sequence_schema
from resolver.recovery_scenarios import recovery_scenario,recovery_scenario_assess
from resolver.recovery_orchestration import (
    recovery_reservation_schema,reserve_recovery_target,recovery_target,
    settle_recovery_reservation,mark_recovery_dispatch,acknowledge_recovery_reservation,
)

ROOT=Path(__file__).resolve().parents[1]

class ForwardTerminalLifecycleTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.db=self.base/"agent.sqlite"
        self.inbox=self.base/"inbox"
        self.inbox.mkdir()
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE incidents (id TEXT PRIMARY KEY,event TEXT,state TEXT,created REAL,updated REAL,session TEXT,report TEXT,proposal TEXT)")
        self.contract=recovery_scenario("dns-redundancy-v1")["contract_sha256"]
        self.physical={"dns1":"service:dns1","dns2":"service:dns2"}
        self.binding={"scenario":"dns-redundancy-v1","contract_sha256":self.contract,
            "targets":{"dns1":{"kind":"technitium","device":"dns1","unit":"dns.service","dns_server":"dns1"},
                       "dns2":{"kind":"technitium","device":"dns2","unit":"dns.service","dns_server":"dns2"}}}
        self.state=dict.fromkeys(self.physical,"stopped")
        self.admission=Mock(return_value=True)
        self.adapters={}
        for name in self.physical:
            def start(dispatch,n=name):
                self.state[n]="healthy"
                return True
            self.adapters[name]={"observe":Mock(side_effect=lambda n=name:self.state[n]),"start":Mock(side_effect=start),"verify":Mock(return_value=True),"accepted":Mock(return_value=True)}
        self.ack=Mock(side_effect=lambda target,dispatch:{"status":"application_verified","target":target,"dispatch_id":dispatch})
        self.sequence=hashlib.sha256(json.dumps(["case",1,self.binding],sort_keys=True,separators=(",",":")).encode()).hexdigest()
        self.env={"sqlite3":sqlite3,"json":json,"hashlib":hashlib,"time":time,"math":math,"uuid":uuid,"Path":Path,
                  "DB":str(self.db),"INBOX":self.inbox,"KEY":None,"device_rpc":Mock(),"dns_probe":Mock(),
                  "service_recovery_observe":Mock(),"application_health":Mock(),"monitoring_direct_health":Mock(),
                  "recovery_scenario":recovery_scenario,"forward_recovery_tick":forward_recovery_tick,"forward_finalize":forward_finalize,
                  "forward_reconcile_abandoned":Mock(return_value=[]),"service_recovery_enrollment":Mock(return_value={}),
                  "application_health_enrollment":Mock(return_value={}),"incidents_list":lambda:[],"chat":Mock(),"alloy_prom_sample":Mock(return_value=(0,time.time()))}
        exec(compile((ROOT/"resolver/runtime.py").read_text(encoding="utf-8"),str(ROOT/"resolver/runtime.py"),"exec"),self.env)
        for fn in (reserve_recovery_target,recovery_target,settle_recovery_reservation,mark_recovery_dispatch,acknowledge_recovery_reservation):
            self.env[fn.__name__]=fn
        with sqlite3.connect(self.db) as db:
            recovery_reservation_schema(db)
            sequence_schema(db)
            db.execute("INSERT INTO resolver_cases VALUES ('case','fp','dispatching',1,1,NULL,1,1,NULL,'firing',1,'')")
            db.execute("INSERT INTO resolver_episodes VALUES ('case',1,'fp',1,NULL,NULL)")
            db.execute("INSERT INTO incidents VALUES ('case','{}','open',1,1,'s',NULL,NULL)")
            db.execute("INSERT INTO resolver_settings VALUES (1,?)",(json.dumps({"auto_mode":"full","emergency_stop":False}),))
        self.env["resolver_forward_observe"]=Mock(return_value="healthy")
        self.env["resolver_forward_enrollment"]=Mock(return_value=self.binding)

    def reach_completed(self):
        for _ in range(2):
            status=forward_recovery_tick(self.db,self.sequence,"dns-redundancy-v1",self.adapters,self.admission,physical_targets=self.physical,incident="case",generation=1)
        self.assertEqual(status,"terminal_review")
        self.assertEqual(forward_finalize(self.db,self.sequence,"case",1,self.contract,self.physical,lambda name:self.state[name],self.admission,self.ack),"completed")

    def test_both_dns_unavailable_reaches_resolved_without_verified_repair(self):
        self.reach_completed()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_cases SET phase='verifying',operation=?,attempts=1",(self.sequence,))
        case={"id":"case","generation":1,"phase":"verifying","attempts":1,"operation":self.sequence,"fingerprint":"fp","started":1}
        self.env["resolver_forward_terminal_tick"](case,self.binding)
        case["phase"]="verification_review"
        self.env["resolver_forward_terminal_tick"](case,self.binding)
        case["phase"]="review_running"
        self.env["resolver_forward_terminal_tick"](case,self.binding)
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute("SELECT phase FROM resolver_cases WHERE id='case'").fetchone()[0],"resolved")
            self.assertEqual(db.execute("SELECT outcome FROM resolver_episodes WHERE incident='case'").fetchone()[0],"resolved")
            self.assertIsNone(db.execute("SELECT 1 FROM resolver_outcomes WHERE outcome='verified_repair'").fetchone())
            memory=json.loads(db.execute("SELECT evidence FROM resolver_forward_memory").fetchone()[0])
            self.assertFalse(memory.get("write_authorization"))
            self.assertEqual(memory.get("authority"),"none")

    def test_dns1_healthy_allows_independent_dns2_recovery(self):
        result=recovery_scenario_assess("dns-redundancy-v1",{"dns1":{"process":"running","application":"healthy"},"dns2":{"process":"stopped","application":"unhealthy"}})
        self.assertEqual(result["findings"][0]["status"],"healthy")
        self.assertEqual(result["findings"][1]["status"],"recovery_candidate_operator_review")
        self.state["dns1"]="healthy"
        self.assertEqual(forward_recovery_tick(self.db,"b"*64,"dns-redundancy-v1",self.adapters,self.admission),"pending")
        self.adapters["dns1"]["start"].assert_not_called()
        self.assertEqual(forward_recovery_tick(self.db,"b"*64,"dns-redundancy-v1",self.adapters,self.admission),"completed")
        self.adapters["dns2"]["start"].assert_called_once()

    def test_both_dns_down_are_independent_candidates(self):
        result=recovery_scenario_assess("dns-redundancy-v1",{k:{"process":"stopped","application":"unhealthy"} for k in ("dns1","dns2")})
        self.assertEqual([f["status"] for f in result["findings"]],["recovery_candidate_operator_review","recovery_candidate_operator_review"])

    def test_incorrect_ack_never_finalizes(self):
        for _ in range(2):
            forward_recovery_tick(self.db,self.sequence,"dns-redundancy-v1",self.adapters,self.admission,physical_targets=self.physical,incident="case",generation=1)
        self.ack.side_effect=lambda target,dispatch:{"status":"application_verified","target":"service:wrong","dispatch_id":dispatch}
        self.assertEqual(forward_finalize(self.db,self.sequence,"case",1,self.contract,self.physical,lambda name:self.state[name],self.admission,self.ack),"waiting_ack")

    def test_health_loss_during_finalization_keeps_gate(self):
        for _ in range(2):
            forward_recovery_tick(self.db,self.sequence,"dns-redundancy-v1",self.adapters,self.admission,physical_targets=self.physical,incident="case",generation=1)
        def ack(target,dispatch):
            self.state["dns2"]="stopped"
            return {"status":"application_verified","target":target,"dispatch_id":dispatch}
        self.ack.side_effect=ack
        self.assertEqual(forward_finalize(self.db,self.sequence,"case",1,self.contract,self.physical,lambda name:self.state[name],self.admission,self.ack),"waiting_health")

    def test_emergency_stop_blocks_forward_progress(self):
        self.admission.return_value=False
        self.assertEqual(forward_recovery_tick(self.db,self.sequence,"dns-redundancy-v1",self.adapters,self.admission,physical_targets=self.physical,incident="case",generation=1),"blocked")
        self.adapters["dns1"]["start"].assert_not_called()

    def test_forward_training_export_excludes_positive_review(self):
        self.reach_completed()
        with sqlite3.connect(self.db) as db:
            db.execute("UPDATE resolver_cases SET phase='resolved',operation=?",(self.sequence,))
            db.execute("UPDATE resolver_episodes SET ended=10,outcome='resolved'")
            db.execute("CREATE TABLE IF NOT EXISTS resolver_forward_memory (sequence_id TEXT PRIMARY KEY,incident TEXT,generation INTEGER,fingerprint TEXT,evidence TEXT,created REAL)")
            proof={"sequence":self.sequence,"contract_sha256":self.contract,"independent_health":True,"causal_attribution":False,"operations":[],"scenario":"dns-redundancy-v1","authority":"none","write_authorization":False}
            db.execute("INSERT OR IGNORE INTO resolver_forward_memory VALUES (?,?,?,?,?,?)",(self.sequence,"case",1,"fp",json.dumps(proof),10))
        rows=list(self.env["resolver_forward_training_rows"]())
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]["record_type"],"forward_recovery_observation")
        self.assertFalse(rows[0]["eligible_for_positive_review"])
        self.assertFalse(rows[0]["write_authorization"])
        self.assertFalse(rows[0]["causal_attribution"])

    def test_forward_snapshot_reports_quarantine(self):
        forward_recovery_tick(self.db,self.sequence,"dns-redundancy-v1",self.adapters,self.admission,physical_targets=self.physical,incident="case",generation=1)
        snap=self.env["forward_recovery_snapshot"](str(self.db))
        self.assertTrue(snap["quarantine"])
        self.assertEqual(snap["authority"],"none")
        self.assertEqual(len(snap["sequences"]),1)
