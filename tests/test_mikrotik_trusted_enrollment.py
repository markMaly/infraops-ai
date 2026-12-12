import unittest
from resolver.mikrotik_trusted_enrollment import validate, contract, review


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.row=dict(device="crs328",identity="CRS328",serial="LAB123",port="ether10",
                      mac="02:12:34:56:78:90",object_id="*A1",endpoint="ap1",
                      role="access",management_path_id="oob1",topology_sha256="a"*64)
        self.observation=dict(self.row,observed=990,endpoint_mapped=True,
                              management_independent=True,management_probe_verified=True,
                              protected=False)

    def test_matched_never_authorizes(self):
        result=review([self.row],"crs328","ether10",self.observation,now=1000)
        self.assertEqual(result["status"],"OBSERVATION_MATCHED")
        self.assertTrue(result["identity_matched"])
        self.assertFalse(result["write_authorized"])
        self.assertEqual(result["contract_sha256"],contract(self.row))

    def test_identity_and_topology_changes(self):
        for key,value in (("serial","other"),("object_id","*B1"),("mac","02:00:00:00:00:01"),
                          ("endpoint","ap2"),("topology_sha256","b"*64),("identity","other")):
            with self.subTest(key=key):
                self.assertEqual(review([self.row],"crs328","ether10",
                    dict(self.observation,**{key:value}),now=1000)["status"],"BLOCKED")

    def test_protection_and_management(self):
        for change in (dict(protected=True),dict(management_independent=False),
                       dict(management_probe_verified=False),dict(endpoint_mapped=False),
                       dict(observed=900),dict(observed=1001)):
            with self.subTest(change=change):
                self.assertEqual(review([self.row],"crs328","ether10",
                    dict(self.observation,**change),now=1000)["status"],"BLOCKED")

    def test_ambiguous_enrollment(self):
        with self.assertRaises(ValueError):
            validate([self.row,self.row])
        alias=dict(self.row,device="alias",port="ether11",object_id="*A2",
                   endpoint="ap2",mac="02:12:34:56:78:91")
        with self.assertRaises(ValueError):
            validate([self.row,alias])

    def test_uplink_and_invalid_mac(self):
        for change in (dict(role="uplink"),dict(role="management"),
                       dict(mac="00:00:00:00:00:00"),dict(mac="01:00:00:00:00:01")):
            with self.subTest(change=change),self.assertRaises(ValueError):
                validate([dict(self.row,**change)])

    def test_contract_changes_with_identity(self):
        self.assertNotEqual(contract(self.row),contract(dict(self.row,serial="LAB456")))

    def test_router_identity_collision_across_serials(self):
        for identity in ("CRS328","crs328"):
            with self.subTest(identity=identity):
                other=dict(self.row,device="other",serial="LAB456",identity=identity,
                           mac="02:12:34:56:78:91",endpoint="ap2")
                with self.assertRaises(ValueError):
                    validate([self.row,other])

    def test_multiple_ports_on_same_router_remain_valid(self):
        other=dict(self.row,port="ether11",object_id="*A2",
                   mac="02:12:34:56:78:91",endpoint="ap2")
        self.assertEqual(len(validate([self.row,other])),2)

    def test_distinct_router_identities_remain_valid(self):
        other=dict(self.row,device="crs310",identity="CRS310",serial="LAB456",
                   mac="02:12:34:56:78:91",endpoint="ap2")
        self.assertEqual(len(validate([self.row,other])),2)

    def test_negative_evidence_clock_rejected(self):
        result=review([self.row],"crs328","ether10",
                      dict(self.observation,observed=-10),now=0)
        self.assertFalse(result["identity_matched"])
        self.assertFalse(result["write_authorized"])
