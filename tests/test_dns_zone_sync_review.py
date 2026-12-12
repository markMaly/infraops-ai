import copy
import importlib.util
import unittest
from resolver.dns_zone_sync_review import review_zone, serial_relation


@unittest.skipUnless(importlib.util.find_spec("dns"),"dnspython integration dependency required")
class ZoneSyncReviewTests(unittest.TestCase):
    def setUp(self):
        self.zone={"zone":"example.test.","serial":10,"complete":True,"records":[
            {"owner":"example.test.","type":"SOA","ttl":3600,"data":"ns.example.test. admin.example.test. 10 3600 600 86400 300"},
            {"owner":"example.test.","type":"NS","ttl":3600,"data":"ns.example.test."},
            {"owner":"ns.example.test.","type":"A","ttl":300,"data":"192.168.7.36"},
            {"owner":"host.example.test.","type":"AAAA","ttl":300,"data":"2001:db8::1"},
            {"owner":"alias.example.test.","type":"CNAME","ttl":300,"data":"host.example.test."}]}
        self.observed=copy.deepcopy(self.zone)

    def review(self):
        result=review_zone(self.zone,self.observed)
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["delete_authorized"])
        self.assertFalse(result["automatic_sync"])
        return result

    def test_equivalent_record_order_and_ipv6(self):
        self.observed["records"][3]["data"]="2001:0db8:0:0:0:0:0:1"
        self.observed["records"].reverse()
        self.assertEqual(self.review()["status"],"MATCHED")

    def test_missing_and_extra_rrsets(self):
        self.observed["records"].pop()
        self.observed["records"].append({"owner":"extra.example.test.","type":"A","ttl":300,"data":"192.168.7.99"})
        result=self.review()
        self.assertEqual(result["status"],"DRIFT")
        self.assertEqual({p["action"] for p in result["proposals"]},
                         {"review_missing_rrset","review_extra_rrset_no_delete"})

    def test_ttl_change(self):
        self.observed["records"][2]["ttl"]=600
        self.assertTrue(self.review()["proposals"][0]["ttl_changed"])

    def test_incomplete_or_conflicting_snapshot(self):
        self.observed["complete"]=False
        self.assertEqual(self.review()["status"],"UNVERIFIED")
        self.observed["complete"]=True
        self.observed["records"].append({"owner":"alias.example.test.","type":"A","ttl":300,"data":"192.168.7.99"})
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_out_of_zone_and_soa_mismatch(self):
        self.observed["records"][2]["owner"]="other.test."
        self.assertEqual(self.review()["status"],"UNVERIFIED")
        self.observed=copy.deepcopy(self.zone)
        self.observed["serial"]=11
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_multiple_cname_targets_rejected(self):
        self.observed["records"].append({"owner":"alias.example.test.","type":"CNAME",
                                        "ttl":300,"data":"other.example.test."})
        self.assertEqual(self.review()["status"],"UNVERIFIED")

    def test_identical_invalid_baseline_and_observation_rejected(self):
        self.zone["records"].append({"owner":"alias.example.test.","type":"CNAME",
                                    "ttl":300,"data":"other.example.test."})
        self.observed=copy.deepcopy(self.zone)
        self.assertEqual(self.review()["status"],"UNVERIFIED")


class SerialTests(unittest.TestCase):
    def test_serial_arithmetic(self):
        self.assertEqual(serial_relation(0,2**32-1),"newer")
        self.assertEqual(serial_relation(2**32-1,0),"older")
        self.assertEqual(serial_relation(2**31,0),"ambiguous")
        self.assertEqual(serial_relation(10,10),"equal")
