import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver.nas_health import nas_enrollment,nas_sample,nas_classify,nas_collect,nas_snapshot

class NasHealthTests(unittest.TestCase):
    now=100000
    def setUp(self):
        self.spec={"device":"qnap","kind":"pool_used_percent","resource":"pool1","threshold":90}
    def test_capacity_threshold_and_unknown(self):
        for v,status in [(89,"observed_normal"),(90,"capacity_warning"),(101,"unknown"),(-1,"unknown"),(float("nan"),"unknown")]:
            self.assertEqual(nas_classify(self.spec,(v,self.now),self.now)["status"],status)
        self.assertEqual(nas_classify(self.spec,(20,self.now-301),self.now)["status"],"unknown")
    def test_health_binary_only(self):
        for kind in ("pool_healthy","disk_healthy","service_healthy"):
            spec=dict(self.spec,kind=kind,threshold=None)
            self.assertEqual(nas_classify(spec,(0,self.now),self.now)["status"],"health_warning")
            self.assertEqual(nas_classify(spec,(1,self.now),self.now)["status"],"observed_normal")
            self.assertEqual(nas_classify(spec,(2,self.now),self.now)["status"],"unknown")
            self.assertFalse(nas_classify(spec,(0,self.now),self.now)["automatic_repair"])
    def test_invalid_enrollment(self):
        for entries in ([dict(self.spec,resource='bad"')],[self.spec,self.spec],[dict(self.spec,threshold=101)],[dict(self.spec,kind="arbitrary")]):
            with self.assertRaises(ValueError):
                nas_enrollment(entries)
    def test_persistence_history_and_source_freshness(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            self.assertEqual(nas_snapshot(db)["resources"],[])
            nas_collect(db,[self.spec],lambda s,n:(90,n),self.now)
            nas_collect(db,[self.spec],lambda s,n:(92,n),self.now+1)
            self.assertEqual(len(nas_snapshot(db,self.now+1)["history"]),1)
            self.assertEqual(nas_snapshot(db,self.now+302)["resources"][0]["status"],"stale")
            nas_collect(db,[self.spec],lambda s,n:(20,n),self.now+400)
            self.assertEqual(len(nas_snapshot(db,self.now+400)["history"]),2)
            nas_collect(db,[],now=self.now+401)
            self.assertEqual(nas_snapshot(db,self.now+401)["resources"],[])
    def test_failed_reader_unknown(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            def fail(*args):
                raise TimeoutError
            nas_collect(db,[self.spec],fail,self.now)
            self.assertEqual(nas_snapshot(db,self.now)["resources"][0]["status"],"unknown")
    def test_transport_identity_and_unique_series(self):
        def response(device):
            return io.BytesIO(json.dumps({"status":"success","data":{"resultType":"vector","result":[{"metric":{"job":"infraops-nas","device":device,"resource":"pool1","infraops_sample":k},"value":[self.now,str(v)]} for k,v in [("value",90),("timestamp",self.now)]]}}).encode())
        with patch("resolver.nas_health.urllib.request.build_opener") as factory:
            opener=factory.return_value
            opener.open.return_value=response("qnap")
            self.assertEqual(nas_sample(self.spec,self.now),(90,self.now))
            opener.open.return_value=response("other")
            with self.assertRaises(ValueError):
                nas_sample(self.spec,self.now)
