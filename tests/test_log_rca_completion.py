import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver.log_correlation import incident_log_evidence,log_enrollment,log_projection,loki_incident_query
from resolver.rca_engine import rca_assess,rca_store
from resolver.rca_review import rca_review,rca_reviewable,rca_training_rows,jira_rca_publish

class LogRcaTests(unittest.TestCase):
    def setUp(self):
        self.labels={"host":"dns1"}
        self.streams=[{"stream":self.labels,"values":[["990000000000","OOM killer private-password"],["990000000000","OOM killer private-password"],["1010000000000","TLS handshake failed secret"]]}]
    def test_projection_no_raw_data_or_duplicate(self):
        result=incident_log_evidence("dns",{"dns":self.labels},1000,1010,lambda *a:self.streams)
        self.assertEqual(result["status"],"observed")
        self.assertEqual(result["patterns"][0],{"category":"memory_pressure","before_onset":1,"after_onset":0})
        self.assertNotIn("private-password",json.dumps(result))
        self.assertNotIn("secret",json.dumps(result))
    def test_wrong_identity_and_unavailable(self):
        for stream in ([{"stream":{"host":"other"},"values":[]}],None):
            result=incident_log_evidence("dns",{"dns":self.labels},1000,1010,lambda *a:stream)
            self.assertEqual(result["status"],"unavailable")
    def test_invalid_enrollment(self):
        for e in ({"dns":{"job":"all"}},{"dns":{"host":'a" OR x'}},[]):
            with self.assertRaises(ValueError):
                log_enrollment(e)
    def test_missing_and_old_incident(self):
        self.assertEqual(incident_log_evidence("dns",{},1000,1010)["status"],"not_enrolled")
        self.assertEqual(incident_log_evidence("dns",{},1000,4000)["status"],"outside_window")
    def test_after_onset_not_causal(self):
        logs=log_projection(self.streams,self.labels,900,1100,1000)
        result=rca_assess({"log_evidence":logs},[],True)
        self.assertEqual([x["hypothesis"] for x in result["hypotheses"]],["memory_pressure"])
        self.assertFalse(result["hypotheses"][0]["confirmed"])
    def test_loki_transport(self):
        import io
        with patch("urllib.request.build_opener") as build:
            build.return_value.open.return_value=io.BytesIO(json.dumps({"status":"success","data":{"resultType":"streams","result":self.streams}}).encode())
            self.assertEqual(loki_incident_query(self.labels,900,1100),self.streams)
            self.assertIn("http://loki:3100/",build.return_value.open.call_args.args[0])
    def test_review_and_export_and_jira(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER)")
                c.execute("INSERT INTO resolver_cases VALUES ('i',1)")
                c.execute("CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT)")
                c.execute("INSERT INTO resolver_episodes VALUES ('i',1,'fp','resolved')")
            self.assertEqual(rca_reviewable(db),[])
            rca_store(db,"i",1,rca_assess({"certificate_health":{"status":"expired"}},[],False),100)
            row=rca_reviewable(db)[0]
            body={k:row[k] for k in ("incident","generation","digest","hypothesis")}
            body["verdict"]="confirmed"
            self.assertEqual(rca_review(db,body)["status"],"recorded")
            self.assertEqual(rca_review(db,body)["status"],"unchanged")
            self.assertEqual(rca_training_rows(db)[0]["operator_verdict"],"confirmed")
            with self.assertRaises(ValueError):
                rca_review(db,dict(body,hypothesis="memory_pressure"))
            rca_review(db,dict(body,verdict="refuted"))
            self.assertEqual(rca_training_rows(db)[0]["operator_verdict"],"refuted")
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE maintenance_items(id TEXT,source TEXT,target TEXT)")
                c.execute("INSERT INTO maintenance_items VALUES ('p','recurrence','fp')")
                c.execute("CREATE TABLE jira_problems(id TEXT,state TEXT,issue_key TEXT)")
                c.execute("INSERT INTO jira_problems VALUES ('p','sent','OPS-1')")
            client=Mock()
            client._validate_key.side_effect=lambda k:k
            self.assertEqual(jira_rca_publish(db,client),"sent")
            self.assertEqual(jira_rca_publish(db,client),"idle")
            client._write.assert_called_once()
            self.assertIn("refuted",client.document.call_args.args[0])
