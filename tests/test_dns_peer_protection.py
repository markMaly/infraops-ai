import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from resolver.dns_peer_protection import reserve, mark_uncertain, quarantine


class DnsPeerProtectionTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"claims.db"
        self.rows=[dict(role=r,device=r,address=a,name="canary.example.test",expected_a="192.168.7.99")
                   for r,a in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]

    def attempt(self,role,dispatch,peer_healthy=True,stamp=99):
        plain={}
        services={}
        for row in self.rows:
            name=row["role"]
            ident=dict(device=name,address=row["address"])
            healthy=name!=role and peer_healthy
            plain[name]=dict(ident,dns_transports={"udp":healthy,"tcp":healthy},
                             transport_source_times={"udp":stamp,"tcp":stamp})
            services[name]=dict(ident,process="running" if healthy else "stopped",observed=stamp)
        return reserve(self.path,role,dispatch,self.rows,plain,{},services,now=100)

    def test_healthy_peer_required(self):
        self.assertFalse(self.attempt("dns1","a"*64,peer_healthy=False))
        self.assertFalse(self.attempt("dns1","a"*64,stamp=60))
        self.assertTrue(self.attempt("dns1","a"*64))

    def test_concurrent_claims(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            jobs=[pool.submit(self.attempt,role,dispatch) for role,dispatch in
                  (("dns1","a"*64),("dns2","b"*64))]
            self.assertEqual(sum(j.result() for j in jobs),1)

    def test_uncertain_persists(self):
        self.assertTrue(self.attempt("dns1","a"*64))
        self.assertFalse(mark_uncertain(self.path,"dns2","a"*64))
        self.assertTrue(mark_uncertain(self.path,"dns1","a"*64))
        self.assertFalse(self.attempt("dns2","b"*64))
        with sqlite3.connect(self.path) as db:
            self.assertTrue(quarantine(db))
            self.assertEqual(db.execute("SELECT state FROM dns_recovery_reservation").fetchone()[0],"uncertain")

    def test_empty_and_malformed_ledger(self):
        with sqlite3.connect(self.path) as db:
            self.assertFalse(quarantine(db))
            db.execute("CREATE VIEW dns_recovery_reservation AS SELECT * FROM absent_table")
            self.assertTrue(quarantine(db))

    def test_missing_reservation_with_unresolved_attempt_blocks_both_peers(self):
        for state in ("executing","uncertain",None,"unknown"):
            with self.subTest(state=state):
                with sqlite3.connect(self.path) as db:
                    db.execute("CREATE TABLE IF NOT EXISTS dns_recovery_attempts(dispatch TEXT PRIMARY KEY,role TEXT,started REAL,state TEXT)")
                    db.execute("DELETE FROM dns_recovery_attempts")
                    db.execute("INSERT INTO dns_recovery_attempts VALUES (?,?,?,?)",("a"*64,"dns1",90,state))
                self.assertFalse(self.attempt("dns2","b"*64))
                self.assertFalse(self.attempt("dns1","c"*64))

    def test_orphaned_fence_blocks_new_reservation(self):
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE dns_recovery_fences(token INTEGER PRIMARY KEY,dispatch TEXT,role TEXT,issued REAL)")
            db.execute("INSERT INTO dns_recovery_fences VALUES (1,?,?,90)",("a"*64,"dns1"))
        self.assertFalse(self.attempt("dns2","b"*64))
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE dns_recovery_attempts(dispatch TEXT PRIMARY KEY,role TEXT,started REAL,state TEXT)")
            db.execute("INSERT INTO dns_recovery_attempts VALUES (?,?,90,'verified_reserved')",("a"*64,"dns2"))
        self.assertFalse(self.attempt("dns2","b"*64))

    def test_consumed_dispatch_cannot_be_reserved_again(self):
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE dns_recovery_attempts(dispatch TEXT PRIMARY KEY,role TEXT,started REAL,state TEXT)")
            db.execute("INSERT INTO dns_recovery_attempts VALUES (?,?,90,'verified_reserved')",("a"*64,"dns1"))
        self.assertFalse(self.attempt("dns1","a"*64))

    def test_retained_history_blocks_global_quarantine_without_reservation(self):
        from resolver.executor_guard import distributed_coordination_quarantine
        for table in ("dns_recovery_attempts","dns_recovery_fences",
                      "dns_recovery_verification"):
            with self.subTest(table=table):
                self.path.unlink(missing_ok=True)
                with sqlite3.connect(self.path) as db:
                    db.execute("CREATE TABLE "+table+"(evidence TEXT)")
                    self.assertFalse(quarantine(db))
                    db.execute("INSERT INTO "+table+" VALUES ('retained')")
                    self.assertTrue(quarantine(db))
                    self.assertTrue(distributed_coordination_quarantine(db))
                self.assertFalse(self.attempt("dns2","b"*64))

    def test_verified_attempt_without_release_still_blocks_new_dispatch(self):
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE dns_recovery_attempts(dispatch TEXT PRIMARY KEY,role TEXT,started REAL,state TEXT)")
            db.execute("INSERT INTO dns_recovery_attempts VALUES (?,?,90,'verified_reserved')",("a"*64,"dns1"))
            self.assertTrue(quarantine(db))
        self.assertFalse(self.attempt("dns2","b"*64))

    def test_empty_history_view_fails_closed(self):
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE VIEW dns_recovery_fences AS SELECT 1 WHERE 0")
            self.assertTrue(quarantine(db))
