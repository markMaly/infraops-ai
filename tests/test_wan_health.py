import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock,patch
import io
import json
from resolver.wan_health import wan_enrollment,classify_wan,wan_collect,wan_snapshot,wan_probe_sample

class WanHealthTests(unittest.TestCase):
    def setUp(self):
        self.spec={"id":"starlink","expected_active":True,"probes":["sl-a","sl-b","sl-c"],"dns_probe":"sl-dns"}
        self.now=100000
    def samples(self,values):
        return {k:(v,self.now) for k,v in zip([*self.spec["probes"],self.spec["dns_probe"]],values)}
    def test_classification_matrix(self):
        for values,status in [([1,1,1,1],"healthy"),([0,0,0,0],"path_unreachable"),([1,0,1,1],"partial_connectivity"),([1,1,1,0],"dns_failure_suspected"),([1,1,1,None],"dns_evidence_missing"),([1,None,1,1],"unknown")]:
            with self.subTest(status=status):
                result=classify_wan(self.spec,self.samples(values),self.now)
                self.assertEqual(result["status"],status)
                self.assertFalse(result["automatic_failover"])
    def test_stale_and_inactive(self):
        samples=self.samples([1,1,1,1])
        samples["sl-a"]=(1,self.now-121)
        self.assertEqual(classify_wan(self.spec,samples,self.now)["status"],"unknown")
        self.assertEqual(classify_wan(dict(self.spec,expected_active=False),{},self.now)["status"],"intentionally_inactive")
    def test_duplicate_and_shared_probes_rejected(self):
        for entries in ([dict(self.spec,probes=["a","a","b"])],[self.spec,dict(self.spec,id="5g")],[dict(self.spec,dns_probe='x";')]):
            with self.assertRaises(ValueError):
                wan_enrollment(entries)
    def test_persistence_requires_three_observations(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            for i in range(3):
                now=self.now+i*60
                wan_collect(db,[self.spec],lambda p,n:(0,n),now)
                self.assertEqual(wan_snapshot(db,now)[0]["persistent_warning"],i==2)
            wan_collect(db,[self.spec],lambda p,n:(1,n),self.now+180)
            self.assertFalse(wan_snapshot(db,self.now+180)[0]["persistent_warning"])
            self.assertEqual(wan_snapshot(db,self.now+400)[0]["status"],"stale")
    def test_inactive_never_probed(self):
        with tempfile.TemporaryDirectory() as d:
            reader=Mock()
            wan_collect(Path(d)/"db",[dict(self.spec,expected_active=False)],reader,self.now)
            reader.assert_not_called()
    def test_query_identity_and_timestamp(self):
        def response(instance):
            return io.BytesIO(json.dumps({"status":"success","data":{"resultType":"vector","result":[{"metric":{"job":"infraops-wan","instance":instance,"infraops_sample":k},"value":[self.now,str(v)]} for k,v in [("value",1),("timestamp",self.now)]]}}).encode())
        with patch("urllib.request.build_opener") as factory:
            opener=factory.return_value
            opener.open.return_value=response("sl-a")
            self.assertEqual(wan_probe_sample("sl-a",self.now),(1,self.now))
            opener.open.return_value=response("wrong")
            with self.assertRaises(ValueError):
                wan_probe_sample("sl-a",self.now)
