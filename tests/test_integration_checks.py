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


    def test_credential_changes_invalidate_persisted_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            service = IntegrationService(Path(tmp)/"db.sqlite",Fernet.generate_key())
            request={"action":"save","integration":"fibaro","device":"hc3","endpoint":"https://hc3","credentials":{"username":"test","password":"old"}}
            service.change(request)
            checks=ConnectionChecks(service,{("fibaro","hc3"):lambda p: True})
            self.assertEqual(checks.check("fibaro","hc3")["status"],"ok")
            service.change(dict(request,credentials={"username":"test","password":"new"}))
            self.assertEqual(checks.status("fibaro","hc3")["status"],"unverified")
            self.assertEqual(checks.check("fibaro","hc3")["status"],"ok")
            service.store.delete("fibaro","hc3")
            self.assertEqual(checks.status("fibaro","hc3")["status"],"unverified")

    def test_inflight_probe_cannot_validate_changed_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            service=IntegrationService(Path(tmp)/"db.sqlite",Fernet.generate_key())
            request={"action":"save","integration":"fibaro","device":"hc3","endpoint":"https://hc3","credentials":{"username":"test","password":"old"}}
            service.change(request)
            def adapter(profile):
                service.change(dict(request,credentials={"username":"test","password":"new"}))
                return True
            checks=ConnectionChecks(service,{("fibaro","hc3"):adapter})
            self.assertEqual(checks.check("fibaro","hc3")["status"],"unverified")
            self.assertEqual(checks.status("fibaro","hc3")["status"],"unverified")

    def test_future_timestamp_does_not_suppress_new_check(self):
        from unittest.mock import patch, Mock
        with tempfile.TemporaryDirectory() as tmp:
            service=IntegrationService(Path(tmp)/"db.sqlite",Fernet.generate_key())
            service.change({"action":"save","integration":"fibaro","device":"hc3","endpoint":"https://hc3","credentials":{"username":"test","password":"secret"}})
            adapter=Mock(return_value=True)
            checks=ConnectionChecks(service,{("fibaro","hc3"):adapter})
            with patch("resolver.integration_checks.time.time",return_value=200):
                checks.check("fibaro","hc3")
            with patch("resolver.integration_checks.time.time",return_value=100):
                checks.check("fibaro","hc3")
            self.assertEqual(adapter.call_count,2)
