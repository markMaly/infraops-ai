import unittest
from resolver.dns_live_probe import dns_live_observations,dns_probe_enrollment

class LiveDnsTests(unittest.TestCase):
    def setUp(self):
        self.rows=[dict(role=r,device=r,address=a,name="canary.example.test",expected_a="192.168.7.99") for r,a in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]
    def test_partial_transport_is_not_verified(self):
        result=dns_live_observations(self.rows,query=lambda t,p:t["role"]=="dns1" and p=="udp",clock=lambda:100)
        self.assertFalse(result["dns1"]["independent_dns_health"])
        self.assertFalse(result["dns2"]["independent_dns_health"])
    def test_two_independent_targets(self):
        calls=[]
        result=dns_live_observations(self.rows,query=lambda t,p:calls.append((t["address"],p)) or True,clock=lambda:100)
        self.assertEqual(len(set(calls)),4)
        self.assertTrue(result["dns1"]["independent_dns_health"])
        self.assertIsNone(result["dns1"]["doh"])
    def test_duplicate_address_rejected(self):
        self.rows[1]["address"]=self.rows[0]["address"]
        with self.assertRaises(ValueError):
            dns_probe_enrollment(self.rows)
    def test_unavailable_not_healthy(self):
        def fail(*args):
            raise TimeoutError
        result=dns_live_observations(self.rows,query=fail)
        self.assertIsNone(result["dns1"]["available"])
        self.assertFalse(result["dns1"]["independent_dns_health"])

    def test_slow_query_cannot_be_healthy(self):
        ticks=[100]
        def query(target,transport):
            ticks[0]+=6
            return True
        result=dns_live_observations(self.rows,query=query,clock=lambda:ticks[0])
        for observation in result.values():
            self.assertIsNone(observation["available"])
            self.assertFalse(observation["independent_dns_health"])

    def test_observed_is_oldest_transport_start(self):
        ticks=[100]
        def query(target,transport):
            ticks[0]+=2
            return True
        result=dns_live_observations(self.rows,query=query,clock=lambda:ticks[0])
        self.assertEqual(result["dns1"]["observed"],100)
        self.assertEqual(result["dns1"]["transport_source_times"],{"udp":100,"tcp":102})
        self.assertTrue(result["dns1"]["independent_dns_health"])

    def test_unsupported_transport_rejected_before_io(self):
        from resolver.dns_live_probe import dns_direct_query
        with self.assertRaises(ValueError):
            dns_direct_query(self.rows[0],"invalid")
