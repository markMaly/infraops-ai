import unittest
from resolver.application_health import application_health,application_health_enrollment

class ApplicationHealthTests(unittest.TestCase):
    def test_fresh_independent_result(self):
        for v,s in [(1,"healthy"),(0,"unhealthy")]:
            self.assertEqual(application_health("app",900,1000,lambda p:(v,999))["status"],s)
    def test_old_or_invalid_samples(self):
        for sample in [(1,900),(1,800),(1,1006),(2,999),(float("nan"),999),(True,999)]:
            self.assertEqual(application_health("app",900,1000,lambda p:sample)["status"],"unknown")
    def test_duplicate_and_invalid_enrollment(self):
        spec={"device":"nuc","probe":"app"}
        self.assertEqual(application_health_enrollment([spec]),{"nuc":"app"})
        for rows in ([spec,spec],[spec,dict(spec,device="other")],[dict(spec,probe='bad"')]):
            with self.assertRaises(ValueError):
                application_health_enrollment(rows)


    def test_prometheus_transport_and_identity(self):
        import json
        import io
        import urllib.parse
        from unittest.mock import patch
        from resolver.application_health import application_probe_sample
        metric={"job":"infraops-application","instance":"app"}
        rows=[{"metric":dict(metric,infraops_sample="value"),"value":[1000,"1"]},{"metric":dict(metric,infraops_sample="timestamp"),"value":[1000,"999"]}]
        def response(rows):
            return io.BytesIO(json.dumps({"status":"success","data":{"resultType":"vector","result":rows}}).encode())
        with patch("urllib.request.build_opener") as build:
            opener=build.return_value
            opener.open.return_value=response(rows)
            self.assertEqual(application_probe_sample("app"),(1,999))
            req=opener.open.call_args.args[0]
            self.assertEqual(urllib.parse.urlsplit(req.full_url).netloc,"prometheus:9090")
            self.assertIn('instance="app"',urllib.parse.parse_qs(urllib.parse.urlsplit(req.full_url).query)["query"][0])
            self.assertEqual(opener.open.call_args.kwargs["timeout"],8)
            self.assertIsNone(build.call_args.args[1].redirect_request())
            for bad in ([],rows[:1],rows+[rows[0]],[rows[0],rows[0]],[dict(rows[0],metric=dict(rows[0]["metric"],instance="other")),rows[1]]):
                opener.open.return_value=response(bad)
                with self.assertRaises(ValueError):
                    application_probe_sample("app")
            for raw in (b"x"*65537,b'{"status":"error"}'):
                opener.open.return_value=io.BytesIO(raw)
                with self.assertRaises(ValueError):
                    application_probe_sample("app")
            opener.reset_mock()
            with self.assertRaises(ValueError):
                application_probe_sample('bad"')
            opener.open.assert_not_called()

    def test_enrollment_and_reader_failure(self):
        for entries in (None, [{}], [{"device":"bad name","probe":"app"}], [{"device":"app","probe":True}], [{"device":"app","probe":"p"}]*31):
            with self.assertRaises(ValueError):
                application_health_enrollment(entries)
        def unavailable(probe):
            raise TimeoutError()
        self.assertEqual(application_health("app",900,1000,unavailable),{"status":"unknown"})
