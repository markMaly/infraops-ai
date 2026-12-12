import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver import rollback_engine as mod

class RollbackAcceptanceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"acceptance.json"
        self.record={"target":"service:dns1","version":"v1","contract_sha256":"a"*64,"accepted_at":100,"expires_at":200,"atomic_apply_restore":True,"independent_health":True,"crash_tests":True,"evidence":"acceptance-1"}
    def write(self,records):
        self.path.write_text(json.dumps(records))
        self.path.chmod(0o600)
    def check(self,now=150):
        return mod.production_rollback_acceptance("service:dns1","v1","a"*64,path=self.path,now=now)
    def test_unregistered_adapter_cannot_be_authorized(self):
        with patch.object(mod,"production_rollback_acceptance",return_value=True) as acceptance:
            self.assertFalse(mod.production_rollback_ready("service:dns1","v1"))
            acceptance.assert_not_called()
    def test_registered_contract_is_checked(self):
        with patch.object(mod,"PRODUCTION_ROLLBACK_ADAPTERS",{("service:dns1","v1"):"a"*64}),patch.object(mod,"production_rollback_acceptance",return_value=False) as acceptance:
            self.assertFalse(mod.production_rollback_ready("service:dns1","v1"))
            acceptance.assert_called_once_with("service:dns1","v1","a"*64)
    def test_untrusted_or_missing_file(self):
        self.assertFalse(self.check())
        self.write([self.record])
        self.assertFalse(self.check()) # /tmp is not a trusted acceptance ancestor
        self.path.chmod(0o644)
        self.assertFalse(self.check())
    def test_acceptance_document_semantics(self):
        # Isolate filesystem trust checks; production file validation still runs.
        from unittest.mock import MagicMock
        import stat
        directory=MagicMock(st_mode=stat.S_IFDIR|0o700,st_uid=0)
        regular=MagicMock(st_mode=stat.S_IFREG|0o600,st_uid=0,st_nlink=1)
        self.write([self.record])
        with patch.object(Path,"lstat",return_value=directory),patch.object(Path,"resolve",return_value=self.path),patch("os.fstat",return_value=regular):
            self.assertTrue(self.check())
            self.assertFalse(self.check(200))
            self.assertFalse(self.check(99))
            for changes in ({"atomic_apply_restore":False},{"crash_tests":1},{"expires_at":100000},{"contract_sha256":"b"*64},{"evidence":"invalid evidence"}):
                self.write([dict(self.record,**changes)])
                self.assertFalse(self.check())
            self.write([self.record,self.record])
            self.assertFalse(self.check())
