import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.diagnostic_workflow_selection import diagnostic_live_cases, diagnostic_workflow_collect

class DiagnosticLiveIntegrationTests(unittest.TestCase):
    def test_live_evidence_and_supersession(self):
        with tempfile.TemporaryDirectory() as tmp:
            db=str(Path(tmp)/"db")
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER,started REAL,phase TEXT,last_received REAL)")
                conn.execute("CREATE TABLE incidents(id TEXT,event TEXT)")
                conn.execute("CREATE TABLE continuous_inspection_latest(site TEXT,target TEXT,result TEXT)")
                conn.execute("INSERT INTO resolver_cases VALUES ('case1',1,100,'diagnosing',100)")
                conn.execute("INSERT INTO incidents VALUES (?,?)",("case1",json.dumps({"labels":{"site":"bernolakovo","target":"dns1","incident_type":"dns","device_type":"dns"}})))
                findings=[{"check":"dns_udp","status":"failed","observation_time":101,"evidence":True,"fresh":True},{"check":"network_link","status":"failed","observation_time":101,"evidence":True,"fresh":False}]
                conn.execute("INSERT INTO continuous_inspection_latest VALUES (?,?,?)",("bernolakovo","dns1",json.dumps({"findings":findings})))
            enrollment=[{"workflow_id":"dns-flow","incident_type":"dns","device_type":"dns","runbook":"dns_udp","ai_allowed":False}]
            cases=diagnostic_live_cases(db,enrollment,now=102)
            self.assertEqual(len(cases),1)
            incident,evidence=cases[0]
            self.assertEqual(len(evidence["observations"]),1)
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE resolver_cases SET generation=2")
            self.assertEqual(diagnostic_workflow_collect(db,enrollment,incident,evidence,now=103)["status"],"superseded")
