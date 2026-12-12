import unittest
from resolver.dns_failure_detection import classify


class DnsFailureDetectionTests(unittest.TestCase):
    def setUp(self):
        self.rows=[dict(role=r,device=r,address=a,name="canary.example.test",expected_a="192.168.7.99")
                   for r,a in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]
        self.plain={}
        self.encrypted={}
        self.services={}
        for row in self.rows:
            role=row["role"]
            ident=dict(device=row["device"],address=row["address"])
            self.plain[role]=dict(ident,dns_transports={"udp":True,"tcp":True},
                                 transport_source_times={"udp":99,"tcp":99})
            self.encrypted[role]=dict(ident,protocols={p:dict(status="healthy",healthy=True,observed=99)
                                                       for p in ("doh","dot")})
            self.services[role]=dict(ident,process="running",observed=99)

    def report(self):
        result=classify(self.rows,self.plain,self.encrypted,self.services,now=100)
        self.assertFalse(result["automatic_recovery"])
        self.assertFalse(result["write_authorized"])
        return result

    def test_healthy(self):
        self.assertEqual(self.report()["status"],"CLASSIC_REDUNDANCY_HEALTHY")
        self.assertEqual(self.report()["members"]["dns1"]["state"],"HEALTHY")

    def test_encrypted_certificate_failure(self):
        self.encrypted["dns1"]["protocols"]["dot"].update(status="certificate_invalid",healthy=False)
        member=self.report()["members"]["dns1"]
        self.assertEqual(member["state"],"ENCRYPTED_DNS_DEGRADED")
        self.assertIn("tls_certificate_validation_failed",member["findings"])

    def test_stopped_conflicting_evidence(self):
        self.services["dns1"]["process"]="stopped"
        report=self.report()
        self.assertEqual(report["members"]["dns1"]["state"],"CONFLICTING_EVIDENCE")
        self.assertEqual(report["verified_classic_peers"],["dns2"])

    def test_stopped_service_suspected(self):
        self.services["dns1"]["process"]="stopped"
        self.plain["dns1"]["dns_transports"]={"udp":False,"tcp":False}
        self.encrypted["dns1"]["protocols"]={}
        self.assertEqual(self.report()["members"]["dns1"]["state"],"STOPPED_SERVICE_SUSPECTED")

    def test_stale_and_wrong_identity(self):
        self.plain["dns1"]["transport_source_times"]={"udp":60,"tcp":101}
        self.plain["dns2"]["address"]="192.168.7.36"
        self.assertEqual(self.report()["status"],"NO_VERIFIED_CLASSIC_DNS")

    def test_missing_evidence(self):
        self.plain={}
        self.encrypted={}
        self.services={}
        self.assertEqual(self.report()["members"]["dns1"]["state"],"INSUFFICIENT_EVIDENCE")

    def test_incoherent_transport_pair_cannot_verify_peer(self):
        self.plain["dns1"]["transport_source_times"]={"udp":70,"tcp":99}
        report=self.report()
        self.assertEqual(report["members"]["dns1"]["checks"]["udp"],"unknown")
        self.assertEqual(report["members"]["dns1"]["checks"]["tcp"],"unknown")
        self.assertEqual(report["verified_classic_peers"],["dns2"])

    def test_transport_pair_boundary_is_valid(self):
        self.plain["dns1"]["transport_source_times"]={"udp":84,"tcp":99}
        self.assertEqual(self.report()["status"],"CLASSIC_REDUNDANCY_HEALTHY")

    def test_negative_clock_is_unverified(self):
        result=classify(self.rows,self.plain,self.encrypted,self.services,now=-1)
        self.assertEqual(result["status"],"UNVERIFIED")
        self.assertFalse(result["write_authorized"])

    def test_negative_transport_timestamp_is_unknown(self):
        self.plain["dns1"]["transport_source_times"]={"udp":-1,"tcp":0}
        result=classify(self.rows,self.plain,self.encrypted,self.services,now=0)
        self.assertEqual(result["members"]["dns1"]["checks"]["udp"],"unknown")
        self.assertFalse(result["members"]["dns1"]["classic_healthy"])
