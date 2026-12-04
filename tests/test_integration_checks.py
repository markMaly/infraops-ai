import tempfile
import unittest
from pathlib import Path
from cryptography.fernet import Fernet
from resolver.integration_service import IntegrationService
from resolver.integration_checks import ConnectionChecks

class IntegrationChecksTests(unittest.TestCase):
    def test_persistence_and_invalidation(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = IntegrationService(Path(tmp)/"db.sqlite",Fernet.generate_key())
            service.change({"action":"save","integration":"fibaro","device":"hc3","endpoint":"https://hc3","credentials":{"username":"test","password":"secret"}})
            checks = ConnectionChecks(service,{("fibaro","hc3"):lambda p: True})
            self.assertEqual(checks.check("fibaro","hc3")["status"],"ok")
            self.assertEqual(ConnectionChecks(service,{}).status("fibaro","hc3")["status"],"ok")
            checks.invalidate("fibaro","hc3")
            self.assertEqual(checks.status("fibaro","hc3")["status"],"unverified")
