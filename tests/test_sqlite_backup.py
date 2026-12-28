import hashlib
import importlib.util
import os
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
            if os.name != "nt":
                self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)
            self.assertEqual(BACKUP.verify_backup(self.dest, checksum), checksum)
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


    def test_verify_valid_snapshot_and_detect_tampering(self):
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.execute("INSERT INTO incidents VALUES ('first')")
            db.commit()
        expected = BACKUP.online_backup(self.source, self.dest)
        self.assertEqual(BACKUP.verify_backup(self.dest, expected), expected)
        with closing(sqlite3.connect(self.dest)) as db:
            db.execute("INSERT INTO incidents VALUES ('changed')")
            db.commit()
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            BACKUP.verify_backup(self.dest, expected)

    def test_verify_rejects_sidecars_and_insecure_permissions(self):
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.commit()
        expected = BACKUP.online_backup(self.source, self.dest)
        sidecar=Path(str(self.dest)+"-wal")
        sidecar.touch()
        with self.assertRaisesRegex(ValueError,"standalone"):
            BACKUP.verify_backup(self.dest,expected)
        sidecar.unlink()
        if os.name != "nt":
            self.dest.chmod(0o644)
            with self.assertRaisesRegex(ValueError,"private"):
                BACKUP.verify_backup(self.dest,expected)
        else:
            self.assertEqual(BACKUP.verify_backup(self.dest, expected), expected)

    def test_invalid_timeout_and_checksum_rejected(self):
        for timeout in (True,float("nan"),float("inf"),0,-1,3601):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    BACKUP.online_backup(self.source,self.dest,timeout)
                with self.assertRaises(ValueError):
                    BACKUP.verify_backup(self.dest,"0"*64,timeout)
        with self.assertRaisesRegex(ValueError,"64 hex"):
            BACKUP.verify_backup(self.dest,"invalid")

    def test_matching_hash_of_corrupt_database_is_insufficient(self):
        self.dest.write_bytes(b"not a database")
        self.dest.chmod(0o600)
        expected=hashlib.sha256(self.dest.read_bytes()).hexdigest()
        with self.assertRaises(sqlite3.DatabaseError):
            BACKUP.verify_backup(self.dest,expected)


    def test_stage_recovery_is_byte_identical_and_does_not_modify_source(self):
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.execute("INSERT INTO incidents VALUES ('first')")
            db.commit()
        expected=BACKUP.online_backup(self.source,self.dest)
        candidate=self.root/"recovery.db"
        original=self.source.read_bytes()
        self.assertEqual(BACKUP.stage_recovery(self.dest,candidate,expected),expected)
        self.assertEqual(candidate.read_bytes(),self.dest.read_bytes())
        self.assertEqual(self.source.read_bytes(),original)
        if os.name != "nt":
            self.assertEqual(candidate.stat().st_mode & 0o777,0o600)
        self.assertEqual(BACKUP.verify_backup(candidate,expected),expected)

    def test_stage_recovery_never_overwrites_live_database_or_sidecars(self):
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.commit()
        expected=BACKUP.online_backup(self.source,self.dest)
        original=self.source.read_bytes()
        with self.assertRaises(FileExistsError):
            BACKUP.stage_recovery(self.dest,self.source,expected)
        self.assertEqual(self.source.read_bytes(),original)
        candidate=self.root/"recovery.db"
        sidecar=Path(str(candidate)+"-wal")
        sidecar.write_bytes(b"existing")
        with self.assertRaises(FileExistsError):
            BACKUP.stage_recovery(self.dest,candidate,expected)
        self.assertFalse(candidate.exists())
        self.assertEqual(sidecar.read_bytes(),b"existing")

    def test_stage_recovery_rejects_bad_checksum_without_publishing(self):
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.commit()
        BACKUP.online_backup(self.source,self.dest)
        candidate=self.root/"recovery.db"
        with self.assertRaisesRegex(ValueError,"checksum mismatch"):
            BACKUP.stage_recovery(self.dest,candidate,"0"*64)
        self.assertFalse(candidate.exists())
        self.assertEqual(list(self.root.glob(".sqlite-recovery-*")),[])

    def test_online_backup_rejects_stale_destination_sidecars(self):
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.commit()
        for suffix in ("-wal","-shm","-journal"):
            sidecar=Path(str(self.dest)+suffix)
            sidecar.write_bytes(b"existing")
            with self.assertRaises(FileExistsError):
                BACKUP.online_backup(self.source,self.dest)
            self.assertFalse(self.dest.exists())
            self.assertEqual(sidecar.read_bytes(),b"existing")
            sidecar.unlink()


    def test_verify_rejects_hardlinked_backup(self):
        import os
        with closing(sqlite3.connect(self.source)) as db:
            db.execute("CREATE TABLE incidents(id TEXT)")
            db.commit()
        expected=BACKUP.online_backup(self.source,self.dest)
        alias=self.root/"alias.db"
        os.link(self.dest,alias)
        with self.assertRaisesRegex(ValueError,"private"):
            BACKUP.verify_backup(self.dest,expected)
        alias.unlink()
        self.assertEqual(BACKUP.verify_backup(self.dest,expected),expected)
