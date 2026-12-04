import json
import sqlite3
import unittest
import tempfile
from pathlib import Path
from resolver.preventive_remediation import preventive_enqueue,preventive_authorized,preventive_certificate_bindings,preventive_mark_verified,preventive_prediction_enqueue,preventive_prediction_authorized,preventive_prediction_bindings
from resolver.preventive_maintenance import maintenance_update

class PreventiveRemediationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.now=20000
        self.bindings=[{"certificate_id":"dns1","instance":"dns1"}]
        self.settings={"auto_mode":"full","emergency_stop":False}
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE certificate_health(id TEXT PRIMARY KEY,observed REAL,result TEXT)")
            c.execute("CREATE TABLE resolver_cases(id TEXT PRIMARY KEY,fingerprint TEXT,phase TEXT,generation INTEGER,attempts INTEGER,operation TEXT,next_at REAL,started REAL,attempt_at REAL,grafana TEXT,last_received REAL,detail TEXT)")
            c.execute("CREATE TABLE incidents(id TEXT PRIMARY KEY,event TEXT,state TEXT,created REAL,updated REAL,session TEXT,report TEXT,proposal TEXT)")
            c.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
            c.execute("INSERT INTO certificate_health VALUES (?,?,?)",("dns1",self.now,json.dumps({"status":"expiring","verified_chain":True,"expiry":self.now+86400})))
        maintenance_update(self.db,[{"source":"certificate","target":"dns1","status":"expiring","observed":self.now,"risk":("high","review_renewal_schedule")}],self.now)
    def target(self,labels):
        return {"kind":"certificate","resource":"dns1"}
    def enqueue(self,now=None):
        return preventive_enqueue(self.db,self.bindings,self.target,self.settings,self.now if now is None else now)
    def test_exact_once_and_provenance(self):
        ids=self.enqueue()
        self.assertEqual(len(ids),1)
        self.assertEqual(self.enqueue(),[])
        with sqlite3.connect(self.db) as c:
            event=json.loads(c.execute("SELECT event FROM incidents").fetchone()[0])
        self.assertTrue(preventive_authorized(self.db,event,self.bindings,self.now))
        self.assertFalse(preventive_authorized(self.db,dict(event,id="forged"),self.bindings,self.now))
    def test_safe_and_stop_block(self):
        self.settings["auto_mode"]="safe"
        self.assertEqual(self.enqueue(),[])
        self.settings.update(auto_mode="full",emergency_stop=True)
        self.assertEqual(self.enqueue(),[])
    def test_stale_evidence_block(self):
        self.assertEqual(self.enqueue(self.now+901),[])
    def test_changed_certificate_blocks_dispatch(self):
        self.enqueue()
        with sqlite3.connect(self.db) as c:
            event=json.loads(c.execute("SELECT event FROM incidents").fetchone()[0])
            c.execute("UPDATE certificate_health SET result=?",(json.dumps({"status":"healthy","verified_chain":True,"expiry":self.now+90*86400}),))
        self.assertFalse(preventive_authorized(self.db,event,self.bindings,self.now))
    def test_missing_maintenance_target(self):
        self.assertEqual(preventive_enqueue(self.db,self.bindings,lambda l:None,self.settings,self.now),[])
    def test_duplicate_enrollment(self):
        with self.assertRaises(ValueError):preventive_certificate_bindings(self.bindings*2)

    def test_verified_synthetic_lifecycle_only(self):
        ident=self.enqueue()[0]
        with sqlite3.connect(self.db) as c:
            self.assertFalse(preventive_mark_verified(c,ident,2))
            self.assertTrue(preventive_mark_verified(c,ident,1))
            self.assertEqual(c.execute("SELECT grafana FROM resolver_cases WHERE id=?",(ident,)).fetchone()[0],"resolved")
            event=json.loads(c.execute("SELECT event FROM incidents WHERE id=?",(ident,)).fetchone()[0])
            event.pop("origin")
            c.execute("UPDATE incidents SET event=? WHERE id=?",(json.dumps(event),ident))
            c.execute("UPDATE resolver_cases SET grafana='firing' WHERE id=?",(ident,))
            self.assertFalse(preventive_mark_verified(c,ident,1))
            self.assertEqual(c.execute("SELECT grafana FROM resolver_cases WHERE id=?",(ident,)).fetchone()[0],"firing")
    def test_wrong_alert_denied(self):
        self.enqueue()
        with sqlite3.connect(self.db) as c:
            event=json.loads(c.execute("SELECT event FROM incidents").fetchone()[0])
        event["labels"]["alertname"]="Other alert"
        self.assertFalse(preventive_authorized(self.db,event,self.bindings,self.now))
    def test_malformed_certificate_evidence(self):
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE certificate_health SET result='[]'")
        self.assertEqual(self.enqueue(),[])

    def test_prediction_requires_confirmed_fresh_evidence_and_binding(self):
        spec={"device":"dns1","category":"dns_failure","instance":"dns1","kind":"technitium","resource":"dns1"}
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE prevention_state(device TEXT,category TEXT,observed REAL,sample REAL,status TEXT,streak INTEGER,result TEXT)")
            c.execute("INSERT INTO prevention_state VALUES (?,?,?,?,?,?,?)",("dns1","dns_failure",self.now,self.now,"sustained_pressure",1,"{}"))
        maintenance_update(self.db,[{"source":"prediction","target":"dns1:dns_failure","status":"sustained_pressure","observed":self.now,"risk":("high","investigate_sustained_resource_pressure")}],self.now)
        service=lambda labels:{"kind":"technitium","device":"dns1"}
        docker=lambda labels:None
        enqueue=lambda:preventive_prediction_enqueue(self.db,[spec],service,docker,self.settings,self.now)
        self.assertEqual(enqueue(),[])
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE prevention_state SET streak=2")
        self.assertEqual(len(enqueue()),1)
        self.assertEqual(enqueue(),[])
        with sqlite3.connect(self.db) as c:
            event=json.loads(c.execute("SELECT event FROM incidents").fetchone()[0])
        self.assertTrue(preventive_prediction_authorized(self.db,event,[spec],service,docker,self.now))
        self.assertFalse(preventive_prediction_authorized(self.db,event,[spec],service,docker,self.now+901))
        self.assertFalse(preventive_prediction_authorized(self.db,event,[],service,docker,self.now))
        self.assertFalse(preventive_prediction_authorized(self.db,event,[spec],lambda labels:None,docker,self.now))
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE prevention_state SET status='observed_normal'")
        self.assertFalse(preventive_prediction_authorized(self.db,event,[spec],service,docker,self.now))
    def test_prediction_rejects_storage_and_link_writes(self):
        for category in ("storage_io","storage_capacity","link_failure"):
            with self.assertRaises(ValueError):
                preventive_prediction_bindings([{"device":"nuc","category":category,"instance":"nuc","kind":"ubuntu","resource":"nuc"}])


    def test_advisory_storage_wan_and_freshness(self):
        from resolver.preventive_remediation import preventive_advisory_snapshot
        self.assertEqual(preventive_advisory_snapshot(self.db,self.now),[])
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE prevention_state(device TEXT,category TEXT,observed REAL,sample REAL,status TEXT,streak INTEGER,result TEXT)")
            for category in ("storage_io","storage_capacity","link_failure","cpu_pressure","memory_pressure","dns_failure"):
                c.execute("INSERT INTO prevention_state VALUES (?,?,?,?,?,?,?)",("device",category,self.now,self.now,"sustained_pressure",2,"{}"))
        maintenance_update(self.db,[{"source":"prediction","target":"device:"+category,"status":"sustained_pressure","observed":self.now,"risk":("high","review")} for category in ("storage_io","storage_capacity","link_failure","cpu_pressure","memory_pressure","dns_failure")],self.now)
        rows=preventive_advisory_snapshot(self.db,self.now)
        self.assertEqual(len(rows),6)
        self.assertTrue(all(r["authority"]=="none" and r["automatic_write"] is False and r["requires_operator_review"] is True for r in rows))
        self.assertEqual(preventive_advisory_snapshot(self.db,self.now+901),[])
        with sqlite3.connect(self.db) as c:
            c.execute("UPDATE prevention_state SET streak=1 WHERE category='storage_io'")
            c.execute("UPDATE prevention_state SET status='observed_normal' WHERE category='link_failure'")
        self.assertEqual(len(preventive_advisory_snapshot(self.db,self.now)),4)
        self.assertEqual(preventive_advisory_snapshot(self.db,self.now-1),[])
        with sqlite3.connect(self.db) as c:
            self.assertEqual(c.execute("SELECT COUNT(*) FROM resolver_cases").fetchone()[0],0)
