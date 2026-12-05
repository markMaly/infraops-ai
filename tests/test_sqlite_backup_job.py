import importlib.util
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]/"scripts"
with patch.object(sys,"path",[str(SCRIPTS),*sys.path]):
    spec=importlib.util.spec_from_file_location("sqlite_backup_job",SCRIPTS/"sqlite_backup_job.py")
    JOB=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(JOB)


class BackupJobTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.source=self.root/"history.db"
        self.folder=self.root/"backups"
        self.folder.mkdir(mode=0o700)
        self.metrics=self.root/"backup.prom"
        with sqlite3.connect(self.source) as db:
            db.execute("CREATE TABLE incidents(id INTEGER)")

    def test_retention_and_metrics(self):
        unrelated=self.folder/"manual.db"
        unrelated.write_bytes(b"keep")
        for _ in range(3):
            JOB.run_job(self.source,self.folder,self.metrics,keep=2)
        self.assertEqual(len(JOB.valid_snapshots(self.folder)),2)
        self.assertEqual(unrelated.read_bytes(),b"keep")
        self.assertIn("infraops_sqlite_backup_success 1",self.metrics.read_text())

    def test_failure_does_not_prune(self):
        for _ in range(3):
            JOB.run_job(self.source,self.folder,self.metrics,keep=3)
        before=set(self.folder.glob("*.db"))
        with patch.object(JOB,"online_backup",side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                JOB.run_job(self.source,self.folder,self.metrics,keep=2)
        self.assertEqual(set(self.folder.glob("*.db")),before)
        self.assertIn("infraops_sqlite_backup_success 0",self.metrics.read_text())

    def test_corrupt_retained_snapshot_prevents_prune(self):
        for _ in range(2):
            JOB.run_job(self.source,self.folder,self.metrics,keep=2)
        rows=JOB.valid_snapshots(self.folder)
        rows[0][0].write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            JOB.run_job(self.source,self.folder,self.metrics,keep=2)
        self.assertEqual(len(list(self.folder.glob("*.db"))),3)

    def test_invalid_retention(self):
        for keep in (True,0,1,366):
            with self.assertRaises(ValueError):
                JOB.run_job(self.source,self.folder,self.metrics,keep=keep)

    def test_metrics_cannot_overwrite_database(self):
        before=self.source.read_bytes()
        for destination in (self.source,Path(str(self.source)+"-wal"),self.folder/"backup.prom"):
            with self.assertRaises(ValueError):
                JOB.run_job(self.source,self.folder,destination)
        self.assertEqual(self.source.read_bytes(),before)
        self.assertEqual(list(self.folder.iterdir()),[])

    def test_source_inside_retention_directory_rejected(self):
        source=self.folder/"history.db"
        source.write_bytes(self.source.read_bytes())
        with self.assertRaises(ValueError):
            JOB.run_job(source,self.folder,self.metrics)
        self.assertTrue(source.exists())
