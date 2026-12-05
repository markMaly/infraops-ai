import hashlib
import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest
from contextlib import closing

SPEC = importlib.util.spec_from_file_location("sqlite_backup", Path(__file__).resolve().parents[1]/"scripts"/"sqlite_backup.py")
BACKUP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BACKUP)


class SQLiteBackupTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root/"history.db"
        self.dest = self.root/"backup.db"

    def test_online_backup_includes_committed_wal_data(self):
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.execute("INSERT INTO incidents VALUES ('first')")
            db.commit()
            db.execute("INSERT INTO incidents VALUES ('second')")
            db.commit()
            checksum = BACKUP.online_backup(self.source, self.dest)
            self.assertEqual(checksum, hashlib.sha256(self.dest.read_bytes()).hexdigest())
            self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)
            with closing(sqlite3.connect(self.dest)) as copy:
                self.assertEqual(copy.execute("SELECT id FROM incidents ORDER BY id").fetchall(), [("first",), ("second",)])
                self.assertEqual(copy.execute("PRAGMA integrity_check").fetchall(), [("ok",)])

    def test_existing_destination_is_unchanged(self):
        with closing(sqlite3.connect(self.source)):
            pass
        self.dest.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            BACKUP.online_backup(self.source, self.dest)
        self.assertEqual(self.dest.read_bytes(), b"existing")

    def test_corrupt_source_does_not_publish_backup(self):
        self.source.write_bytes(b"not a database")
        with self.assertRaises(sqlite3.DatabaseError):
            BACKUP.online_backup(self.source, self.dest)
        self.assertFalse(self.dest.exists())
        self.assertEqual(list(self.root.glob(".sqlite-backup-*")), [])

    def test_missing_source_is_not_created(self):
        with self.assertRaises(FileNotFoundError):
            BACKUP.online_backup(self.source, self.dest)
        self.assertFalse(self.source.exists())
        self.assertFalse(self.dest.exists())
