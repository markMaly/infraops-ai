import unittest
from unittest.mock import Mock
from resolver.cloudflare_auto import cloudflare_auto_enrollment,match_cloudflare_auto,cloudflare_auto_observe
class CloudflareAutoTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"t","tunnel_id":"12345678-1234-1234-1234-123456789abc","origin_probe":"origin","dns_probe":"dns","tls_probe":"tls","public_probe":"public"}
        self.state={"service":"cloudflared","id":"a"*64,"status":"exited","running":False}
        self.tunnel={"result":{"id":self.target["tunnel_id"],"status":"down"}}
        self.probes={p:{"status":"healthy" if p in ("origin","dns") else "unhealthy","sample_time":990} for p in ("origin","dns","tls","public")}
        self.rpc=Mock(side_effect=lambda q:self.state if q["_ui"]=="docker_service_status" else self.tunnel)
    def observe(self):
        return cloudflare_auto_observe(self.target,self.rpc,lambda p,a:self.probes[p],900,1000)
    def test_candidate(self):
        self.assertEqual(self.observe()["status"],"repair_candidate")
    def test_origin_failure_blocks(self):
        self.probes["origin"]["status"]="unhealthy"
        self.assertEqual(self.observe()["status"],"unknown")
    def test_running_never_restarted(self):
        self.state["running"]=True
        self.assertEqual(self.observe()["status"],"unknown")
    def test_verified_public_and_tunnel(self):
        self.state.update(running=True,status="running")
        self.tunnel["result"]["status"]="healthy"
        for p in self.probes.values():p["status"]="healthy"
        self.assertEqual(self.observe()["status"],"healthy")
        self.probes["public"]["sample_time"]=899
        self.assertEqual(self.observe()["status"],"unknown")
    def test_exact_tunnel(self):
        self.tunnel["result"]["id"]="wrong"
        self.assertEqual(self.observe()["status"],"unknown")
    def test_enrollment(self):
        e={"instance":"t","tunnel_id":self.target["tunnel_id"],"service":"cloudflared","expected_enabled":True}
        b=cloudflare_auto_enrollment([e])
        labels={"alertname":"InfraOps Cloudflare tunnel unhealthy","instance":"t","tunnel_id":e["tunnel_id"]}
        self.assertEqual(match_cloudflare_auto(labels,b,{"t":self.target})["service"],"cloudflared")
        self.assertIsNone(match_cloudflare_auto(dict(labels,tunnel_id="other"),b,{"t":self.target}))
        with self.assertRaises(ValueError):cloudflare_auto_enrollment([dict(e,expected_enabled=False)])

    def test_nodata_and_duplicate_probe_are_unknown(self):
        for value in ("unknown","nodata",None):
            self.probes["public"]["status"]=value
            self.assertEqual(self.observe()["status"],"unknown")
        self.target["public_probe"]="origin"
        self.assertEqual(self.observe()["status"],"unknown")

    def test_slow_probe_collection_expires_early_evidence(self):
        from unittest.mock import patch
        now=[1000]
        def probe(name,after):
            if name=="public":
                now[0]=1121
            return self.probes[name]
        with patch("time.time",side_effect=lambda:now[0]):
            self.assertEqual(cloudflare_auto_observe(self.target,self.rpc,probe,900)["status"],"unknown")
