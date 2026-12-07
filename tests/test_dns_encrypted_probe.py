import unittest
from resolver.dns_encrypted_probe import validate_encrypted, encrypted_observations


class EncryptedDnsTests(unittest.TestCase):
    def setUp(self):
        self.rows=[dict(role=role,device=role,address=address,
                        name="canary.example.test",expected_a="192.168.7.99",
                        tls_hostname=role+".example.test",doh_port=443,dot_port=853)
                   for role,address in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]

    def test_independent_protocols(self):
        calls=[]
        result=encrypted_observations(self.rows,query=lambda row,p:calls.append((row["address"],p)) or "healthy",clock=lambda:100)
        self.assertEqual(len(set(calls)),4)
        self.assertTrue(result["dns1"]["protocols"]["doh"]["healthy"])
        self.assertTrue(result["dns2"]["protocols"]["dot"]["healthy"])
        self.assertFalse(result["dns1"]["write_authorized"])

    def test_partial_failure(self):
        result=encrypted_observations(self.rows,query=lambda row,p:"certificate_invalid" if p=="dot" else "healthy",clock=lambda:100)
        self.assertTrue(result["dns1"]["protocols"]["doh"]["healthy"])
        self.assertFalse(result["dns1"]["protocols"]["dot"]["healthy"])

    def test_timeout_unknown(self):
        def query(*args):
            raise TimeoutError()
        result=encrypted_observations(self.rows,query=query,clock=lambda:100)
        self.assertIsNone(result["dns1"]["protocols"]["dot"]["healthy"])

    def test_delayed_probe_unverified(self):
        ticks=[100]
        def query(*args):
            ticks[0]+=6
            return "healthy"
        result=encrypted_observations(self.rows,query=query,clock=lambda:ticks[0])
        self.assertEqual(result["dns1"]["protocols"]["doh"]["status"],"unverified")

    def test_invalid_enrollment(self):
        for change in (dict(address="8.8.8.8"),dict(address="127.0.0.1"),
                       dict(tls_hostname="https://dns.example.test"),dict(dot_port=True)):
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate_encrypted(dict(self.rows[0],**change))

    def test_same_address_rejected(self):
        self.rows[1]["address"]=self.rows[0]["address"]
        with self.assertRaises(ValueError):
            encrypted_observations(self.rows)
