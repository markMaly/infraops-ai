import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
from resolver.fibaro_health import fibaro_health_enrollment,fibaro_health_read,fibaro_health_project,fibaro_health_collect,fibaro_health_snapshot

class FibaroHealthTests(unittest.TestCase):
    def setUp(self):
        self.entries=[{"device":"hc3","ids":[1,2,3,4]}]
        self.trusted=[{"integration":"fibaro","device":"hc3","endpoint":"https://hc3.example"}]
        self.spec=fibaro_health_enrollment(self.entries,self.trusted)[0]
        self.profile={"endpoint":"https://hc3.example","username":"user","password":"private-password"}
        self.data=[{"id":1,"enabled":True,"interfaces":["quickApp"],"properties":{"dead":False,"secret":"private-variable"}},{"id":2,"properties":{"dead":True}},{"id":3,"enabled":False},{"id":100,"name":"private-name"}]
    def test_projection_only_enrolled_and_nonsecret(self):
        result=fibaro_health_project(self.spec,self.data)
        self.assertEqual([r["status"] for r in result["resources"]],["reported_reachable","reported_unreachable","disabled","not_observed"])
        self.assertTrue(result["resources"][0]["quick_app"])
        self.assertNotIn("private",json.dumps(result))
        self.assertFalse(result["automatic_repair"])
    def test_duplicate_identity_rejected(self):
        with self.assertRaises(ValueError):
            fibaro_health_project(self.spec,self.data+[self.data[0]])
    def test_enrollment_rejects_untrusted_and_invalid(self):
        for entries,trusted in [(self.entries,[]),(self.entries,self.trusted*2),([{"device":"hc3","ids":[True]}],self.trusted),(self.entries,[dict(self.trusted[0],endpoint="http://hc3")])]:
            with self.assertRaises(ValueError):
                fibaro_health_enrollment(entries,trusted)
    def test_transport_get_only_and_pinned_origin(self):
        with patch("resolver.fibaro_health.urllib.request.build_opener") as factory:
            response=io.BytesIO(json.dumps(self.data).encode())
            response.status=200
            factory.return_value.open.return_value=response
            self.assertEqual(fibaro_health_read(self.spec,self.profile),self.data)
            req=factory.return_value.open.call_args.args[0]
            self.assertEqual(req.full_url,"https://hc3.example/api/devices")
            self.assertEqual(req.get_method(),"GET")
            with self.assertRaises(ValueError):
                fibaro_health_read(self.spec,dict(self.profile,endpoint="https://other.example"))
            factory.return_value.open.assert_called_once()
    def test_persistence_history_and_stale(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            service=Mock()
            service.resolve_for_adapter.return_value=self.profile
            reader=Mock(return_value=self.data)
            fibaro_health_collect(db,self.entries,self.trusted,service,reader,100)
            result=fibaro_health_snapshot(db,100)
            self.assertEqual(result["controllers"][0]["controller"],"api_reachable")
            self.assertEqual(len(result["history"]),5)
            fibaro_health_collect(db,self.entries,self.trusted,service,reader,101)
            self.assertEqual(len(fibaro_health_snapshot(db,101)["history"]),5)
            self.assertEqual(fibaro_health_snapshot(db,702)["controllers"][0]["controller"],"stale")
            service.resolve_for_adapter.assert_called_with("fibaro","hc3")
    def test_credentials_failure_is_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            service=Mock()
            service.resolve_for_adapter.side_effect=KeyError("secret")
            reader=Mock()
            fibaro_health_collect(db,self.entries,self.trusted,service,reader,100)
            result=fibaro_health_snapshot(db,100)
            self.assertEqual(result["controllers"][0]["controller"],"unavailable")
            self.assertTrue(all(r["status"]=="unknown" for r in result["controllers"][0]["resources"]))
            reader.assert_not_called()
