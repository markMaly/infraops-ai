import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.recovery_evidence_auth import sign,verify,admit


class EvidenceAuthenticationTests(unittest.TestCase):
    def setUp(self):
        self.context=dict(source="lab-probe",key_id="epoch1",incident="case1",generation=1,
                          device="dns1",dispatch="a"*64,kind="dns_recovery")
        self.key=b"x"*32
        self.payload={"healthy":True,"samples":3}
        self.envelope=sign(self.context,self.payload,self.key,observed=110)

    def verify(self,envelope=None,context=None,payload=None,key=None,now=115,started=100):
        return verify(self.envelope if envelope is None else envelope,
                      self.context if context is None else context,
                      self.payload if payload is None else payload,
                      self.key if key is None else key,now=now,started=started)

    def test_valid(self):
        self.assertTrue(self.verify())

    def test_payload_and_signature_tampering(self):
        self.assertFalse(self.verify(payload={"healthy":False,"samples":3}))
        self.assertFalse(self.verify(envelope=dict(self.envelope,mac="0"*64)))
        self.assertFalse(self.verify(key=b"y"*32))

    def test_context_binding(self):
        for field,value in (("source","other"),("device","dns2"),("generation",2),
                            ("incident","case2"),("dispatch","b"*64),("key_id","epoch2"),
                            ("kind","mikrotik_poe")):
            with self.subTest(field=field):
                self.assertFalse(self.verify(context=dict(self.context,**{field:value})))

    def test_invalid_times(self):
        for now,started in ((141,100),(109,100),(115,110),(float("nan"),100)):
            self.assertFalse(self.verify(now=now,started=started))

    def test_durable_replay_rejection(self):
        with tempfile.TemporaryDirectory() as root:
            path=Path(root)/"auth.db"
            for index in range(2):
                with sqlite3.connect(path) as db:
                    db.execute("BEGIN IMMEDIATE")
                    self.assertEqual(admit(db,self.envelope,self.context,self.payload,self.key,now=115,started=100),index==0)
            fresh=sign(self.context,self.payload,self.key,observed=111)
            with sqlite3.connect(path) as db:
                db.execute("BEGIN IMMEDIATE")
                self.assertFalse(admit(db,fresh,self.context,self.payload,self.key,now=115,started=100))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM authenticated_recovery_evidence").fetchone()[0],1)

    def test_transaction_required(self):
        with sqlite3.connect(":memory:") as db:
            self.assertFalse(admit(db,self.envelope,self.context,self.payload,self.key,now=115,started=100))
