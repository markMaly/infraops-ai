import unittest

from resolver.mikrotik_endpoint_verification import review_endpoint


class VerificationWindowTests(unittest.TestCase):
    def setUp(self):
        self.policy=dict(endpoint="endpoint1",contract_sha256="a"*64,
                         router_source="router1",probe_source="probe1",
                         checks=["https","fdb","link"])

    def assess(self,timestamps,started=100,now=None):
        samples=[dict(self.policy,observed=t,checks={k:True for k in self.policy["checks"]})
                 for t in timestamps]
        return review_endpoint(self.policy,samples,started=started,
                               now=timestamps[-1]+1 if now is None else now)

    def test_delayed_observations_do_not_verify_repair(self):
        self.assertFalse(self.assess([131,136,141])["endpoint_healthy"])
        self.assertFalse(self.assess([1000,1005,1010])["endpoint_healthy"])

    def test_boundary_and_normal_windows(self):
        for timestamps in ([101,106,111],[130,135,140]):
            with self.subTest(timestamps=timestamps):
                result=self.assess(timestamps)
                self.assertTrue(result["endpoint_healthy"])
                self.assertFalse(result["write_authorized"])
                self.assertFalse(result["provenance_verified"])

    def test_invalid_dispatch_clock(self):
        for started in (-1,True,float("nan"),float("inf")):
            with self.subTest(started=started):
                self.assertFalse(self.assess([1,6,11],started=started)["endpoint_healthy"])

    def test_stale_last_sample_and_short_window(self):
        self.assertFalse(self.assess([101,106,111],now=142)["endpoint_healthy"])
        self.assertFalse(self.assess([101,105,109])["endpoint_healthy"])
