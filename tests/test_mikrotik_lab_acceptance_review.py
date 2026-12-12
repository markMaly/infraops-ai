import json
import sqlite3
import unittest
from resolver.mikrotik_identity_ledger import capture
from resolver.mikrotik_trusted_enrollment import contract
from resolver.mikrotik_verification_pipeline import record_verification
from resolver.mikrotik_lab_acceptance_review import review_lab


class LabAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.dispatch="a"*64
        row=dict(device="crs328",identity="CRS328",serial="LAB123",port="ether10",
                 mac="02:12:34:56:78:90",object_id="*A1",endpoint="ap1",
                 role="access",management_path_id="oob1",topology_sha256="b"*64)
        obs=dict(row,observed=995,endpoint_mapped=True,management_independent=True,
                 management_probe_verified=True,protected=False,disabled=False,poe_out="auto-on")
        self.db.execute("CREATE TABLE poe_execution_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL,state TEXT)")
        with self.db:
            self.db.execute("INSERT INTO poe_execution_claims VALUES (?,?,?,?,?)",
                            (self.dispatch,"crs328","ether10",990,"claimed"))
            capture(self.db,"poe",self.dispatch,[row],obs,1000)
            self.db.execute("UPDATE poe_execution_claims SET state='executing'")
            policy=dict(endpoint="ap1",contract_sha256=contract(row),router_source="crs328",
                        probe_source="probe1",checks=["https","fdb","link","poe"])
            samples=[dict(policy,observed=t,checks={k:True for k in policy["checks"]})
                     for t in (1001,1006,1011)]
            self.assertTrue(record_verification(self.db,"poe",self.dispatch,policy,samples,started=1000,now=1012))
            self.db.execute("UPDATE poe_execution_claims SET state='verified'")

    def review(self):
        result=review_lab(self.db,"poe",self.dispatch)
        self.assertEqual(result["decision"],"NO_GO")
        self.assertFalse(result["production_authorized"])
        return result

    def test_consistent_not_authorized(self):
        result=self.review()
        self.assertEqual(result["lab_evidence"],"CONSISTENT_UNAUTHENTICATED")
        self.assertTrue(result["quarantine_clear"])

    def test_tampered_sample(self):
        raw=self.db.execute("SELECT evidence FROM physical_verification_evidence").fetchone()[0]
        evidence=json.loads(raw)
        evidence["samples"][1]["checks"]["https"]=False
        self.db.execute("UPDATE physical_verification_evidence SET evidence=?",(json.dumps(evidence),))
        self.assertEqual(self.review()["lab_evidence"],"UNVERIFIED")

    def test_uncertain_claim(self):
        self.db.execute("UPDATE poe_execution_claims SET state='uncertain'")
        self.assertEqual(self.review()["lab_evidence"],"UNVERIFIED")

    def test_other_unresolved_claim(self):
        self.db.execute("INSERT INTO poe_execution_claims VALUES (?,?,?,?,?)",
                        ("c"*64,"other","ether11",1013,"uncertain"))
        self.assertFalse(self.review()["quarantine_clear"])

    def test_missing_evidence(self):
        self.db.execute("DELETE FROM physical_verification_evidence")
        self.assertEqual(self.review()["lab_evidence"],"UNVERIFIED")
