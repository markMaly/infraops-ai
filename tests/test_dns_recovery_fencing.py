import sqlite3
import unittest
from resolver.dns_recovery_fencing import issue, owns


class DNSFenceTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.dispatch="a"*64
        self.db.execute("CREATE TABLE dns_recovery_reservation(slot INTEGER PRIMARY KEY,role TEXT,dispatch TEXT,created REAL,state TEXT)")
        self.db.execute("CREATE TABLE dns_recovery_attempts(dispatch TEXT PRIMARY KEY,role TEXT,started REAL,state TEXT)")
        self.db.execute("INSERT INTO dns_recovery_reservation VALUES (1,?,?,100,'claimed')",("dns1",self.dispatch))
        self.db.execute("INSERT INTO dns_recovery_attempts VALUES (?,?,100,'executing')",(self.dispatch,"dns1"))
        self.db.commit()

    def mint(self):
        self.db.execute("BEGIN IMMEDIATE")
        token=issue(self.db,"dns1",self.dispatch,100)
        self.db.commit()
        return token

    def test_exact_owner(self):
        token=self.mint()
        self.assertTrue(owns(self.db,"dns1",self.dispatch,token))
        self.assertFalse(owns(self.db,"dns2",self.dispatch,token))
        self.assertFalse(owns(self.db,"dns1","b"*64,token))
        self.assertFalse(owns(self.db,"dns1",self.dispatch,token+1))
        self.assertFalse(owns(self.db,"dns1",self.dispatch,True))

    def test_duplicate_dispatch_rejected(self):
        self.mint()
        with self.assertRaises(sqlite3.IntegrityError),self.db:
            self.db.execute("BEGIN IMMEDIATE")
            issue(self.db,"dns1",self.dispatch,101)

    def test_uncertain_reservation_denied(self):
        token=self.mint()
        self.db.execute("UPDATE dns_recovery_reservation SET state='uncertain'")
        self.assertFalse(owns(self.db,"dns1",self.dispatch,token))

    def test_finished_attempt_denied(self):
        token=self.mint()
        self.db.execute("UPDATE dns_recovery_attempts SET state='verified_reserved'")
        self.assertFalse(owns(self.db,"dns1",self.dispatch,token))

    def test_monotonic_after_simulated_operator_release(self):
        previous=self.mint()
        # Fixture only: no production release mechanism exists.
        self.db.execute("UPDATE dns_recovery_reservation SET dispatch=?",("b"*64,))
        self.db.execute("INSERT INTO dns_recovery_attempts VALUES (?,?,101,'executing')",("b"*64,"dns1"))
        token=issue(self.db,"dns1","b"*64,101)
        self.db.commit()
        self.assertGreater(token,previous)
        self.assertFalse(owns(self.db,"dns1",self.dispatch,previous))
        self.assertTrue(owns(self.db,"dns1","b"*64,token))

    def test_no_transaction_denied(self):
        with self.assertRaises(ValueError):
            issue(self.db,"dns1",self.dispatch,100)
