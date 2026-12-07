import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.audit_retention import compact_audit_projections

class RetentionTests(unittest.TestCase):
    def test_only_resolved_projection_is_compacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=str(Path(tmp)/"db")
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE resolver_cases(id TEXT,generation INTEGER,phase TEXT,operation TEXT)")
                db.executemany("INSERT INTO resolver_cases VALUES (?,?,?,?)",[("a",1,"resolved",None),("b",1,"diagnosing",None),("c",1,"resolved","pending")])
                db.execute("CREATE TABLE recovery_eligibility_scoped(incident_id TEXT,generation INTEGER,observed REAL,result TEXT)")
                db.executemany("INSERT INTO recovery_eligibility_scoped VALUES (?,1,1,'{}')",[("a",),("b",),("c",)])
            result=compact_audit_projections(path,before=100,now=40*86400)
            self.assertEqual(result["recovery_eligibility_scoped"],1)
            with sqlite3.connect(path) as db:
                self.assertEqual(db.execute("SELECT incident_id FROM recovery_eligibility_scoped ORDER BY incident_id").fetchall(),[("b",),("c",)])
                self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_projection_archive").fetchone()[0],1)
            self.assertEqual(compact_audit_projections(path,before=100,now=40*86400)["recovery_eligibility_scoped"],0)
