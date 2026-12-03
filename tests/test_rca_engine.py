import tempfile
import sqlite3
import unittest
from pathlib import Path
from resolver.rca_engine import rca_assess,rca_store,rca_history

class RcaTests(unittest.TestCase):
    def test_independent_evidence_and_no_authority(self):
        result=rca_assess({"certificate_health":{"status":"expired"},"cloudflare_recovery":{"status":"public_tls_failure"}},[],False)
        row=result["hypotheses"][0]
        self.assertEqual(row["confidence"],"supported_candidate")
        self.assertFalse(row["confirmed"])
        self.assertFalse(result["automatic_write"])
    def test_duplicate_source_not_inflated(self):
        result=rca_assess({"nas_recovery":{"status":"storage_warning"},"monitoring_evidence":[{"source":"nas","status":"health_warning"}]*10},[],False)
        self.assertEqual(result["hypotheses"][0]["score"],2)
    def test_change_only_hypothesis(self):
        result=rca_assess({},[{"first_observed":100}],True)
        self.assertEqual(result["hypotheses"][0]["confidence"],"candidate")
        self.assertTrue(result["history"]["recurring"])
    def test_history_not_causal(self):
        result=rca_assess({"verified_repairs":[{}],"similar_incidents":[{}]},[],True)
        self.assertEqual(result["hypotheses"],[])
    def test_upstream_and_capacity(self):
        result=rca_assess({"root_cause_candidates":[{"reason":"enrolled_upstream_dependency"}],"monitoring_evidence":[{"source":"capacity","status":"threshold_exceeded"}]},[],False)
        self.assertEqual(result["hypotheses"][0]["hypothesis"],"capacity_pressure")
    def test_persistence_dedup_generation(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            self.assertEqual(rca_history(db,"i",1),[])
            with sqlite3.connect(db) as c:
                c.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER)")
                c.execute("INSERT INTO resolver_cases VALUES ('i',1)")
            result=rca_assess({},[],False)
            self.assertTrue(rca_store(db,"i",1,result,100))
            self.assertFalse(rca_store(db,"i",1,result,101))
            self.assertFalse(rca_store(db,"i",2,result,102))
            self.assertEqual(len(rca_history(db,"i",1)),1)
    def test_unknown_evidence_not_positive(self):
        self.assertEqual(rca_assess({"certificate_health":{"status":"unavailable"},"network_recovery":{"status":"unknown"}},[],False)["hypotheses"],[])
