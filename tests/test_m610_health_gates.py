import unittest
from scripts import m610_health_gates as gates


class HealthGateTests(unittest.TestCase):
    base="http://127.0.0.1:9090"
    now=1000

    def config(self):
        return {name:{"query":"test_metric","expected_series":1} for name in gates.GATES}

    def evaluate(self, config, samples):
        return gates.evaluate(config,self.base,lambda *args:samples,lambda:self.now)

    def test_all_healthy_never_authorizes_release(self):
        result=self.evaluate(self.config(),[{"metric":{"instance":"test"},"value":[1000,"1"]}])
        self.assertEqual(result["diagnostic_status"],"PASS")
        self.assertFalse(result["release_authorized"])

    def test_missing_config(self):
        result=self.evaluate({},[])
        self.assertEqual(result["diagnostic_status"],"FAIL")
        self.assertEqual(result["gates"]["agent"]["status"],"NOT_CONFIGURED")

    def test_unhealthy(self):
        result=self.evaluate(self.config(),[{"metric":{},"value":[1000,"0"]}])
        self.assertEqual(result["gates"]["agent"]["status"],"FAIL")

    def test_missing_stale_nonfinite(self):
        for rows in ([],[{"metric":{},"value":[800,"1"]}],
                     [{"metric":{},"value":[1000,"NaN"]}]):
            with self.subTest(rows=rows):
                result=self.evaluate(self.config(),rows)
                self.assertEqual(result["gates"]["agent"]["status"],"UNVERIFIED")

    def test_duplicate_series(self):
        config={"agent":{"query":"test","expected_series":2}}
        result=self.evaluate(config,[{"metric":{},"value":[1000,"1"]}]*2)
        self.assertEqual(result["gates"]["agent"]["status"],"UNVERIFIED")

    def test_no_remote_endpoint(self):
        for url in ("http://example.org:9090","http://127.0.0.1:9090/path",
                    "http://user:pass@127.0.0.1:9090","http://localhost:9090"):
            with self.subTest(url=url),self.assertRaises(ValueError):
                gates.endpoint(url)
