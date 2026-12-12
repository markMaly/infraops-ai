import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS=Path(__file__).resolve().parents[1]/"scripts"
with patch.object(sys,"path",[str(SCRIPTS),*sys.path]):
    spec=importlib.util.spec_from_file_location("rehearsal",SCRIPTS/"restore_rehearsal.py")
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

class RestoreRehearsalTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.backup=self.root/"backup"
        self.backup.mkdir(mode=0o700)
        def file(name,content):
            path=self.backup/name
            path.write_bytes(content)
            path.chmod(0o600)
            return hashlib.sha256(content).hexdigest()
        self.manifest={"backup_hashes":{n:file(n,b"source") for n in ("agent_path.bak","executor_path.bak")},
            "database_backups":[{"file":"database-0.sqlite","sha256":file("database-0.sqlite",b"fixture")}],
            "executor_ledger_backups":[{"file":"executor-ledger-0.bak","sha256":file("executor-ledger-0.bak",b"ledger")}]}
        self.manifest_hash=file("deployment.json",json.dumps(self.manifest).encode())
        self.dest=self.root/"report"
    def test_tampered_ledger_blocks_before_recovery(self):
        (self.backup/"executor-ledger-0.bak").write_bytes(b"changed")
        with patch.object(mod,"prepare_recovery") as prepare:
            with self.assertRaisesRegex(ValueError,"checksum"):
                mod.rehearsal(self.backup,self.dest,self.manifest_hash,"database-0.sqlite")
            prepare.assert_not_called()
        self.assertFalse(self.dest.exists())
    def test_report_only_never_publishes_recovery_database(self):
        with patch.object(mod,"verify_backup"),patch.object(mod,"prepare_recovery",return_value={"automatic_replay":False}) as prepare:
            report=mod.rehearsal(self.backup,self.dest,self.manifest_hash,"database-0.sqlite")
        prepare.assert_called_once()
        self.assertEqual([p.name for p in self.dest.iterdir()],["report.json"])
        self.assertFalse(report["production_authorized"])
    def test_existing_destination_rejected(self):
        self.dest.mkdir()
        with self.assertRaises(ValueError):
            mod.rehearsal(self.backup,self.dest,self.manifest_hash,"database-0.sqlite")
