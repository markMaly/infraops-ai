import tempfile,sqlite3,json,unittest
from pathlib import Path
from resolver.monitoring_evidence import incident_monitoring_evidence

class MonitoringEvidenceTests(unittest.TestCase):
    def test_exact_fresh_and_sanitized(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE wan_health(id TEXT,observed REAL,result TEXT)")
                c.executemany("INSERT INTO wan_health VALUES (?,?,?)",[("sl",1000,json.dumps({"status":"path_unreachable","reachable_probes":0,"secret":"password"})),("other",1000,json.dumps({"status":"healthy"})),("sl",1,json.dumps({"status":"healthy"}))])
            result=incident_monitoring_evidence(db,"router",{"router":[{"source":"wan","target":"sl"}]},1000)
            self.assertEqual(len(result),1)
            self.assertEqual(result[0]["status"],"path_unreachable")
            self.assertNotIn("secret",result[0])
            self.assertEqual(incident_monitoring_evidence(db,"other",{},1000),[])
    def test_stale_nas_source_timestamp(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE nas_health_latest(device TEXT,observed REAL,result TEXT)")
                c.execute("INSERT INTO nas_health_latest VALUES (?,?,?)",("nas",1000,json.dumps({"status":"health_warning","sample_time":1})))
            self.assertEqual(incident_monitoring_evidence(db,"nas",{"nas":[{"source":"nas","target":"nas"}]},1000),[])
