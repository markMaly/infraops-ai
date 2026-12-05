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


    def test_prometheus_transport_and_exact_identity(self):
        import json
        import urllib.parse
        from unittest.mock import patch,MagicMock
        from resolver.application_health import application_probe_sample
        opener=MagicMock()
        response=opener.open.return_value.__enter__.return_value
        rows=[{"metric":{"job":"infraops-application","instance":"app","infraops_sample":kind},"value":[1000,value]} for kind,value in (("value","1"),("timestamp","999"))]
        def payload(rows):
            return json.dumps({"status":"success","data":{"resultType":"vector","result":rows}}).encode()
        with patch("urllib.request.build_opener",return_value=opener) as build:
            response.read.return_value=payload(rows)
            self.assertEqual(application_probe_sample("app"),(1,999))
            request=opener.open.call_args.args[0]
            self.assertEqual(urllib.parse.urlsplit(request.full_url).netloc,"prometheus:9090")
            self.assertIn('instance="app"',urllib.parse.parse_qs(urllib.parse.urlsplit(request.full_url).query)["query"][0])
            self.assertEqual(opener.open.call_args.kwargs["timeout"],8)
            self.assertIsNone(build.call_args.args[1].redirect_request())
            for bad in (b"x"*65537,b'{"status":"error"}',payload(rows[:1]),payload([rows[0],rows[0]]),payload([rows[0],dict(rows[1],metric=dict(rows[1]["metric"],instance="other"))])):
                response.read.return_value=bad
                with self.assertRaises(ValueError):
                    application_probe_sample("app")
            opener.open.reset_mock()
            with self.assertRaises(ValueError):
                application_probe_sample('bad"')
            opener.open.assert_not_called()

    def test_transport_failure_and_enrollment_bounds(self):
        self.assertEqual(application_health("app",900,1000,lambda _: (_ for _ in ()).throw(TimeoutError())),{"status":"unknown"})
        for rows in (None,[{}],[{"device":"bad name","probe":"app"}],[{"device":"nuc","probe":"app","extra":1}],[{"device":str(i),"probe":str(i)} for i in range(31)]):
            with self.assertRaises(ValueError):
                application_health_enrollment(rows)


    def test_invalid_verification_bounds_fail_closed(self):
        from unittest.mock import Mock
        reader=Mock(return_value=(1,999))
        for after,now in ((float("nan"),1000),(-float("inf"),1000),(900,float("nan")),(True,1000),(1001,1000)):
            with self.subTest(after=after,now=now):
                self.assertEqual(application_health("app",after,now,reader),{"status":"unknown"})
        reader.assert_not_called()

    def test_mismatched_probe_series_cannot_verify_repair(self):
        import io
        import json
        from unittest.mock import patch
        from resolver.application_health import application_probe_sample
        metric={"job":"infraops-application","instance":"app"}
        rows=[
            {"metric":dict(metric,infraops_sample="value",replica="a"),"value":[1000,"1"]},
            {"metric":dict(metric,infraops_sample="timestamp",replica="b"),"value":[1000,"999"]},
        ]
        with patch("urllib.request.build_opener") as build:
            build.return_value.open.return_value=io.BytesIO(json.dumps({"status":"success","data":{"resultType":"vector","result":rows}}).encode())
            self.assertEqual(application_health("app",900,1000,application_probe_sample),{"status":"unknown"})


    def test_mixed_evaluation_times_and_future_source_are_unknown(self):
        import io
        import json
        from unittest.mock import patch
        from resolver.application_health import application_probe_sample
        metric={"job":"infraops-application","instance":"app"}
        with patch("urllib.request.build_opener") as build:
            for evaluation,source in ((1001,"999"),(1000,"1001")):
                rows=[{"metric":dict(metric,infraops_sample="value"),"value":[1000,"1"]},{"metric":dict(metric,infraops_sample="timestamp"),"value":[evaluation,source]}]
                build.return_value.open.return_value=io.BytesIO(json.dumps({"status":"success","data":{"resultType":"vector","result":rows}}).encode())
                self.assertEqual(application_health("app",900,1000,application_probe_sample),{"status":"unknown"})
