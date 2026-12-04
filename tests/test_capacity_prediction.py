import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from resolver.capacity_prediction import capacity_specs,capacity_query,forecast_capacity,capacity_collect,capacity_snapshot

class CapacityTests(unittest.TestCase):
    now=100000
    def samples(self,start,slope):
        return [[self.now-86400+i*300,start+slope*i/12] for i in range(289)]
    def test_linear_projection(self):
        result=forecast_capacity(self.samples(50,1),90,self.now)
        self.assertEqual(result["status"],"projected_threshold")
        self.assertEqual(result["eta_hours"],16)
        self.assertEqual(result["fit_r2"],1)
    def test_threshold_and_stable(self):
        self.assertEqual(forecast_capacity(self.samples(91,0),90,self.now)["status"],"threshold_exceeded")
        self.assertEqual(forecast_capacity(self.samples(50,0),90,self.now)["status"],"stable_or_uncertain")
    def test_stale_sparse_invalid_and_gaps(self):
        for samples in ([],self.samples(50,1)[:20],self.samples(50,1)[:-10],self.samples(50,1)[::12],[[self.now,"NaN"]]):
            with self.subTest(samples=len(samples)):
                self.assertEqual(forecast_capacity(samples,90,self.now)["status"],"insufficient_evidence")
    def test_reject_injected_selectors_and_duplicate_ids(self):
        item={"id":"nuc-disk","kind":"disk_used_percent","instance":"nuc:9100","mountpoint":"/","threshold":90}
        self.assertIn('mountpoint="/"',capacity_specs([item])[0]["expression"])
        for bad in ([dict(item,instance='x"} or up')],[item,item],[dict(item,threshold=101)]):
            with self.assertRaises(ValueError):
                capacity_specs(bad)
    def test_persistence_staleness_and_failed_read(self):
        item={"id":"nuc-memory","kind":"memory_used_percent","instance":"nuc:9100","mountpoint":"","threshold":90}
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            self.assertEqual(capacity_snapshot(db),[])
            capacity_collect(db,[item],lambda s,n:self.samples(50,1),self.now)
            self.assertEqual(capacity_snapshot(db,self.now)[0]["forecast"]["status"],"projected_threshold")
            self.assertEqual(capacity_snapshot(db,self.now+1801)[0]["forecast"]["status"],"stale")
            def fail(*args):
                raise TimeoutError
            capacity_collect(db,[item],fail,self.now+1)
            self.assertEqual(capacity_snapshot(db,self.now+1)[0]["forecast"]["status"],"unavailable")
            capacity_collect(db,[],now=self.now+2)
            self.assertEqual(capacity_snapshot(db,self.now+2),[])
    def test_fixed_origin_and_single_series(self):
        spec={"expression":"up"}
        with patch("resolver.capacity_prediction.urllib.request.build_opener") as factory:
            opener=factory.return_value
            opener.open.return_value=io.BytesIO(json.dumps({"status":"success","data":{"resultType":"matrix","result":[{"values":[[1,"2"]]}]}}).encode())
            self.assertEqual(capacity_query(spec,self.now),[[1,"2"]])
            self.assertTrue(opener.open.call_args.args[0].full_url.startswith("http://prometheus:9090/api/v1/query_range?"))
            opener.open.return_value=io.BytesIO(b'{"status":"success","data":{"resultType":"matrix","result":[]}}')
            with self.assertRaises(ValueError):
                capacity_query(spec,self.now)
