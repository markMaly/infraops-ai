import copy
import unittest
from resolver.mikrotik_endpoint_verification import review_endpoint


class EndpointVerificationTests(unittest.TestCase):
    def setUp(self):
        self.policy=dict(endpoint="ap1",contract_sha256="a"*64,router_source="crs328",
                         probe_source="independent-probe",checks=["icmp","https","fdb","link"])
        self.samples=[dict(self.policy,observed=t,checks={k:True for k in self.policy["checks"]})
                      for t in (101,106,111)]

    def review(self):
        result=review_endpoint(self.policy,self.samples,started=100,now=112)
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["provenance_verified"])
        return result

    def test_matching_observations(self):
        self.assertTrue(self.review()["endpoint_healthy"])

    def test_application_failure(self):
        self.samples[1]["checks"]["https"]=False
        self.assertEqual(self.review()["status"],"UNHEALTHY")

    def test_missing_check(self):
        del self.samples[0]["checks"]["fdb"]
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_wrong_contract(self):
        self.samples[1]["contract_sha256"]="b"*64
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_same_probe_source(self):
        self.policy["probe_source"]="CRS328"
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_repeated_timestamp(self):
        self.samples[1]["observed"]=101
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_insufficient_samples(self):
        self.samples.pop()
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_ping_only_not_sufficient(self):
        self.policy["checks"]=["icmp","fdb","link"]
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_stale_and_future_evidence(self):
        self.assertEqual(review_endpoint(self.policy,self.samples,started=100,now=150)["status"],"UNVERIFIED")
        self.samples[-1]["observed"]=113
        self.assertEqual(self.review()["status"],"UNVERIFIED")
