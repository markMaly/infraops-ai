import io
import json
import unittest
from unittest.mock import patch
from resolver.metric_correlation import metric_window_projection,metric_correlation_enrollment,incident_metric_evidence,correlation_metric_read
from resolver.rca_engine import rca_assess

class MetricCorrelationTests(unittest.TestCase):
    def setUp(self):
        self.onset=2000
        self.now=2600
        self.points=[(t,t,30 if t<1400 else 96) for t in range(200,2601,30)]
    def test_sustained_before(self):
        row=metric_window_projection("memory_pressure",self.points,self.onset,self.now)
        self.assertEqual(row["status"],"pre_onset_anomaly")
        self.assertEqual(row["baseline_median"],30)
    def test_after_only_never_adds_cause(self):
        points=[(t,t,30 if t<2000 else 96) for t,_,_ in self.points]
        row=metric_window_projection("cpu_pressure",points,self.onset,self.now)
        self.assertEqual(row["status"],"post_onset_anomaly")
        r=rca_assess({"metric_evidence":{"status":"observed","metrics":[row]}},[],False)
        self.assertEqual(r["hypotheses"],[])
        self.assertEqual(r["temporal_evidence"][0]["relation"],"followed_observation")
    def test_log_and_metric_support_not_confirmation(self):
        row=metric_window_projection("memory_pressure",self.points,self.onset,self.now)
        r=rca_assess({"metric_evidence":{"status":"observed","metrics":[row]},"log_evidence":{"status":"observed","patterns":[{"category":"memory_pressure","before_onset":2}]}},[],False)
        self.assertEqual(r["hypotheses"][0]["confidence"],"supported_candidate")
        self.assertFalse(r["hypotheses"][0]["confirmed"])
        self.assertFalse(r["automatic_write"])
    def test_stale_scrape_and_gaps(self):
        for points in ([(t,t-90,v) for t,_,v in self.points],self.points[:5],[(t,s,v) for t,s,v in self.points if t<1700 or t>=2000]):
            self.assertEqual(metric_window_projection("memory_pressure",points,self.onset,self.now)["status"],"insufficient_evidence")
    def test_conflicting_scrapes_rejected(self):
        points=self.points[:70]+[(self.points[10][0],self.points[10][1],99)]
        self.assertEqual(metric_window_projection("memory_pressure",points,self.onset,self.now)["status"],"insufficient_evidence")
    def test_invalid_enrollment(self):
        for e in ({"x":{"device":'x"}',"metrics":["cpu_pressure"]}},{"x":{"device":"x","metrics":["arbitrary_promql"]}}):
            with self.assertRaises(ValueError):metric_correlation_enrollment(e)
    def test_unavailable_and_not_enrolled(self):
        e={"x":{"device":"dns1","metrics":["memory_pressure"]}}
        def fail(*args):raise TimeoutError()
        self.assertEqual(incident_metric_evidence("x",e,self.onset,self.now,fail)["metrics"][0]["status"],"unavailable")
        self.assertEqual(incident_metric_evidence("y",e,self.onset,self.now,fail)["status"],"not_enrolled")
    def test_transport_identity_and_scrape_timestamp(self):
        rows=[{"metric":{"job":"infraops-correlation","device":"dns1","infraops_sample":k},"values":[[200,"195" if k=="timestamp" else "40"]]} for k in ("value","timestamp")]
        with patch("urllib.request.build_opener") as opener:
            def response():return io.BytesIO(json.dumps({"status":"success","data":{"resultType":"matrix","result":rows}}).encode())
            opener.return_value.open.side_effect=lambda *a,**kw:response()
            self.assertEqual(correlation_metric_read("dns1","cpu_pressure",200,2600),[(200,195.0,40.0)])
            rows[1]["metric"]["device"]="other"
            with self.assertRaises(ValueError):correlation_metric_read("dns1","cpu_pressure",200,2600)

    def test_missing_post_samples_cannot_prove_no_anomaly(self):
        points=[(t,t,30) for t,_,_ in self.points if t<self.onset]
        row=metric_window_projection("cpu_pressure",points,self.onset,self.now)
        self.assertEqual(row["status"],"insufficient_evidence")
        self.assertFalse(row["post_window_complete"])
        self.assertIsNone(row["post_anomaly"])
        complete=metric_window_projection("cpu_pressure",[(t,t,30) for t,_,_ in self.points],self.onset,self.now)
        self.assertEqual(complete["status"],"no_sustained_anomaly")
        self.assertTrue(complete["post_window_complete"])
