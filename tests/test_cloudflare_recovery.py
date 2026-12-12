import unittest
from resolver.cloudflare_recovery import (
    cloudflare_recovery_diagnose,
    cloudflare_recovery_enrollment,
    independent_public_endpoint_verify,
)

class CloudflareRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"tunnel1","tunnel_id":"12345678-1234-1234-1234-123456789abc","origin_probe":"origin","dns_probe":"dns","tls_probe":"tls","public_probe":"public"}
        self.tunnel={"result":{"id":self.target["tunnel_id"],"status":"down"}}
        self.probes={p:{"status":"healthy","sample_time":990} for p in ("origin","dns","tls","public")}
        self.probes["public"]["status"]="unhealthy"
        self.probes["public"]["endpoint"]="https://app.example.test/health"
    def result(self):
        return cloudflare_recovery_diagnose(self.target,self.tunnel,self.probes,1000)
    def test_down_tunnel_review_only(self):
        self.assertEqual(self.result()["status"],"tunnel_recovery_review_candidate")
        self.assertFalse(self.result()["automatic_write"])
    def test_origin_first(self):
        self.probes["origin"]["status"]="unhealthy"
        self.assertEqual(self.result()["status"],"origin_unhealthy")
    def test_dns_first(self):
        self.probes["dns"]["status"]="unhealthy"
        self.assertEqual(self.result()["status"],"public_dns_failure")
    def test_tls_failure(self):
        self.tunnel["result"]["status"]="healthy"
        self.probes["tls"]["status"]="unhealthy"
        self.assertEqual(self.result()["status"],"public_tls_failure")
    def test_public_reachable(self):
        self.probes["public"]["status"]="healthy"
        self.assertEqual(self.result()["status"],"public_access_observed")
    def test_inactive_and_degraded(self):
        for state,expected in (("inactive","tunnel_inactive"),("degraded","tunnel_degraded")):
            self.tunnel["result"]["status"]=state
            self.assertEqual(self.result()["status"],expected)
    def test_stale_and_wrong_tunnel(self):
        self.probes["origin"]["sample_time"]=800
        self.assertEqual(self.result()["status"],"origin_unverified")
        self.probes["origin"]["sample_time"]=990
        self.tunnel["result"]["id"]="wrong"
        self.assertEqual(self.result()["status"],"unknown")
    def test_validation(self):
        self.assertEqual(cloudflare_recovery_enrollment([self.target])["tunnel1"],self.target)
        for t in (dict(self.target,tunnel_id="arbitrary"),dict(self.target,dns_probe="origin")):
            with self.assertRaises(ValueError):
                cloudflare_recovery_enrollment([t])
        with self.assertRaises(ValueError):
            cloudflare_recovery_enrollment([self.target,self.target])

    def test_independent_public_endpoint_verify(self):
        ok = independent_public_endpoint_verify(
            {
                "source": "public",
                "endpoint": "https://app.example.test/health",
                "status": "healthy",
                "sample_time": 990,
            },
            now=1000,
        )
        self.assertTrue(ok["verified"])
        self.assertFalse(ok["automatic_write"])
        stale = independent_public_endpoint_verify(
            {
                "source": "public",
                "endpoint": "https://app.example.test/health",
                "status": "healthy",
                "sample_time": 1,
            },
            now=1000,
        )
        self.assertFalse(stale["verified"])
        with self.assertRaises(ValueError):
            independent_public_endpoint_verify({"source": "public"}, now=1000)
        result = self.result()
        self.assertEqual(result["public_verify"]["status"], "unhealthy")
