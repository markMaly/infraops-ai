import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing

SPEC=importlib.util.spec_from_file_location("incident_archive",Path(__file__).resolve().parents[1]/"scripts"/"incident_archive.py")
ARCHIVE=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ARCHIVE)


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.source=self.root/"history.db"
        self.dest=self.root/"archive.jsonl"
        with closing(sqlite3.connect(self.source)) as db,db:
            db.execute("CREATE TABLE resolver_episodes (incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT)")
            db.execute("CREATE TABLE resolver_outcomes (incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,detail TEXT,created REAL)")
            db.executemany("INSERT INTO resolver_episodes VALUES (?,?,?,?,?,?)",[("a",1,"fp",1,2,"resolved"),("a",2,"fp",3,None,None),("b",1,"fp2",100,200,"escalated")])
            db.executemany("INSERT INTO resolver_outcomes VALUES (?,?,?,?,?,?,?,?)",[("a",1,"fp","verified_repair",1,"op","ok",2),("a",1,"wrong","verified_repair",1,"bad","bad",2)])

    def test_scope_and_checksum(self):
        before=self.source.read_bytes()
        result=ARCHIVE.export_archive(self.source,self.dest,50)
        lines=self.dest.read_bytes().splitlines(keepends=True)
        records=[json.loads(line) for line in lines]
        self.assertEqual(result["episodes"],1)
        self.assertEqual(records[1]["episode"]["generation"],1)
        self.assertEqual([x["operation"] for x in records[1]["outcomes"]],["op"])
        self.assertEqual(records[-1]["sha256"],hashlib.sha256(b"".join(lines[:-1])).hexdigest())
        self.assertEqual(self.source.read_bytes(),before)
        self.assertEqual(self.dest.stat().st_mode & 0o777,0o600)
        with self.assertRaises(FileExistsError):
            ARCHIVE.export_archive(self.source,self.dest,50)

    def test_limit_never_publishes_partial_archive(self):
        with self.assertRaisesRegex(ValueError,"limit exceeded"):
            ARCHIVE.export_archive(self.source,self.dest,300,limit=1)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.root.glob(".archive-*")),[])

    def test_large_history(self):
        with closing(sqlite3.connect(self.source)) as db,db:
            db.executemany("INSERT INTO resolver_episodes VALUES (?,?,?,?,?,?)",[(f"load-{i}",1,"fp",1,2,"resolved") for i in range(5000)])
            db.execute("CREATE INDEX outcomes_identity ON resolver_outcomes(incident,generation,fingerprint)")
        result=ARCHIVE.export_archive(self.source,self.dest,300)
        self.assertEqual(result["episodes"],5002)
        with self.dest.open() as stream:
            self.assertEqual(sum(1 for _ in stream),5004)

    def test_invalid_cutoff_and_limits(self):
        for cutoff in (True,0,float("nan"),time.time()+100):
            with self.assertRaises(ValueError):
                ARCHIVE.export_archive(self.source,self.dest,cutoff)
        for limit in (True,0,100001):
            with self.assertRaises(ValueError):
                ARCHIVE.export_archive(self.source,self.dest,50,limit)

    def test_excessive_outcomes_never_publish_partial_archive(self):
        with closing(sqlite3.connect(self.source)) as db,db:
            db.executemany("INSERT INTO resolver_outcomes VALUES (?,?,?,?,?,?,?,?)",[("a",1,"fp","verified_repair",1,str(i),"ok",2) for i in range(1000)])
        with self.assertRaisesRegex(ValueError,"Episode outcome limit"):
            ARCHIVE.export_archive(self.source,self.dest,50)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.root.glob(".archive-*")),[])
