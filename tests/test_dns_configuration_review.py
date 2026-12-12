import copy
import unittest
from resolver.dns_configuration_review import FIELDS, field_digest, review_configuration


class DnsConfigurationReviewTests(unittest.TestCase):
    def setUp(self):
        self.rows=[dict(role=r,device=r,address=a,name="canary.example.test",expected_a="192.168.7.99")
                   for r,a in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]
        self.baseline={}
        for row in self.rows:
            role=row["role"]
            self.baseline[role]=dict(device=role,address=row["address"],
                digests={field:field_digest({"field":field,"role":role}) for field in FIELDS})
        self.observed=copy.deepcopy(self.baseline)
        for row in self.observed.values():
            row["observed"]=99

    def review(self):
        result=review_configuration(self.rows,self.baseline,self.observed,now=100)
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["automatic_sync"])
        self.assertFalse(result["baseline_provenance_verified"])
        return result

    def test_legitimate_peer_differences(self):
        self.assertEqual(self.review()["status"],"MATCHED")

    def test_shared_bad_configuration(self):
        for row in self.observed.values():
            row["digests"]["forwarders"]=field_digest(["wrong"])
        report=self.review()
        self.assertEqual(report["status"],"DRIFT")
        for member in report["members"].values():
            self.assertEqual(member["drift"],["forwarders"])

    def test_stale_and_wrong_identity(self):
        self.observed["dns1"]["observed"]=60
        self.observed["dns2"]["address"]="192.168.7.36"
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_missing_field(self):
        del self.observed["dns1"]["digests"]["zones"]
        self.assertEqual(self.review()["members"]["dns1"]["status"],"UNVERIFIED")

    def test_invalid_baseline(self):
        self.baseline["dns1"]["digests"]["dnssec"]="not-a-digest"
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_digest_canonicalization(self):
        self.assertEqual(field_digest({"a":1,"b":2}),field_digest({"b":2,"a":1}))
        self.assertNotEqual(field_digest([1,2]),field_digest([2,1]))
        with self.assertRaises(ValueError):
            field_digest(float("nan"))

    def test_no_raw_configuration_in_report(self):
        secret="sensitive-test-value"
        self.observed["dns1"]["digests"]["resolver_settings"]=field_digest(secret)
        result=self.review()
        self.assertNotIn(secret,str(result))
        self.assertTrue(result["members"]["dns1"]["rollback_candidate"])
