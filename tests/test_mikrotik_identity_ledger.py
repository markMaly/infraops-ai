import sqlite3
import unittest
from resolver.mikrotik_identity_ledger import capture, inspect


class IdentityLedgerTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.dispatch="a"*64
        self.row=dict(device="crs328",identity="CRS328",serial="LAB123",port="ether10",
                      mac="02:12:34:56:78:90",object_id="*A1",endpoint="ap1",
                      role="access",management_path_id="oob1",topology_sha256="b"*64)
        self.observation=dict(self.row,observed=995,endpoint_mapped=True,
                              management_independent=True,management_probe_verified=True,
                              protected=False,disabled=False,poe_out="auto-on")
        self.db.execute("CREATE TABLE poe_execution_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL,state TEXT)")
        self.db.execute("INSERT INTO poe_execution_claims VALUES (?,?,?,?,?)",
                        (self.dispatch,"crs328","ether10",990,"claimed"))
        self.db.commit()

    def save(self):
        capture(self.db,"poe",self.dispatch,[self.row],self.observation,1000)

    def test_capture_and_inspect(self):
        with self.db:
            self.db.execute("BEGIN")
            self.save()
        result=inspect(self.db,"poe",self.dispatch)
        self.assertEqual(result["status"],"RECORDED_CLAIM")
        self.assertEqual(result["baseline"],{"disabled":False,"poe_out":"auto-on"})
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["quarantine_release"])

    def test_requires_transaction_and_rejects_legacy(self):
        self.assertEqual(inspect(self.db,"poe",self.dispatch)["status"],"UNVERIFIED")
        with self.assertRaises(ValueError):
            self.save()

    def test_atomic_rollback(self):
        self.db.execute("BEGIN")
        self.save()
        self.db.rollback()
        self.assertEqual(inspect(self.db,"poe",self.dispatch)["status"],"UNVERIFIED")

    def test_duplicate_and_tampered_contract(self):
        with self.db:
            self.db.execute("BEGIN")
            self.save()
            with self.assertRaises(sqlite3.IntegrityError):
                self.save()
        with self.db:
            self.db.execute("UPDATE physical_identity_evidence SET contract_sha256=?",("c"*64,))
        self.assertEqual(inspect(self.db,"poe",self.dispatch)["status"],"UNVERIFIED")

    def test_executing_claim_and_wrong_baseline_rejected(self):
        with self.db:
            self.db.execute("UPDATE poe_execution_claims SET state='executing'")
            with self.assertRaises(ValueError):
                self.save()
            self.db.execute("UPDATE poe_execution_claims SET state='claimed'")
            self.observation["poe_out"]="off"
            with self.assertRaises(ValueError):
                self.save()
