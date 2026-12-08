import copy
import unittest
from resolver.dns_configuration_review import FIELDS,field_digest
from resolver.dns_recovery_verification import review


class VerificationTests(unittest.TestCase):
    def setUp(self):
        self.rows=[dict(role=r,device=r,address=a,name="internal.example.test",expected_a="192.168.7.99")
                   for r,a in (("dns1","192.168.7.36"),("dns2","192.168.7.23"))]
        self.baseline={r["role"]:dict(device=r["device"],address=r["address"],
                      digests={k:field_digest(k) for k in FIELDS}) for r in self.rows}
        self.samples=[self.sample(t) for t in (105,115,125)]

    def sample(self,t):
        out={"observed":t,"configuration":copy.deepcopy(self.baseline)}
        for config in out["configuration"].values():
            config["observed"]=t-1
        for scope in ("internal","external"):
            rows=copy.deepcopy(self.rows)
            if scope=="external":
                for row in rows:
                    row.update(name="external.example.test",expected_a="203.0.113.1")
            evidence={"plain":{},"encrypted":{},"services":{},"canary":rows}
            for row in rows:
                role=row["role"]
                ident=dict(device=row["device"],address=row["address"])
                evidence["plain"][role]=dict(ident,dns_transports={"udp":True,"tcp":True},
                    transport_source_times={"udp":t-1,"tcp":t-1})
                evidence["encrypted"][role]=dict(ident,protocols={p:dict(status="healthy",healthy=True,observed=t-1)
                    for p in ("doh","dot")})
                evidence["services"][role]=dict(ident,process="running",observed=t-1)
            out[scope]=evidence
        return out

    def assess(self):
        result=review(self.rows,self.baseline,self.samples,started=100,now=126)
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["provenance_verified"])
        return result["status"]

    def test_complete(self):
        self.assertEqual(self.assess(),"CONSISTENT_UNAUTHENTICATED")

    def test_replayed_cycle(self):
        self.samples[1]=copy.deepcopy(self.samples[0])
        self.samples[1]["observed"]=115
        self.assertEqual(self.assess(),"UNVERIFIED")

    def test_peer_failure(self):
        self.samples[1]["external"]["plain"]["dns2"]["dns_transports"]["tcp"]=False
        self.assertEqual(self.assess(),"UNVERIFIED")

    def test_configuration_drift(self):
        self.samples[2]["configuration"]["dns1"]["digests"]["zones"]=field_digest("different")
        self.assertEqual(self.assess(),"UNVERIFIED")

    def test_same_canary(self):
        self.samples[0]["external"]["canary"]=copy.deepcopy(self.rows)
        self.assertEqual(self.assess(),"UNVERIFIED")

    def test_missing_cycle(self):
        self.samples.pop()
        self.assertEqual(self.assess(),"UNVERIFIED")

    def test_external_canary_name_change_rejected(self):
        for row in self.samples[1]["external"]["canary"]:
            row["name"]="different.example.test"
        self.assertEqual(self.assess(),"UNVERIFIED")

    def test_external_canary_answer_change_rejected(self):
        for row in self.samples[2]["external"]["canary"]:
            row["expected_a"]="203.0.113.2"
        self.assertEqual(self.assess(),"UNVERIFIED")

    def test_external_canary_order_does_not_change_contract(self):
        self.samples[1]["external"]["canary"].reverse()
        self.assertEqual(self.assess(),"CONSISTENT_UNAUTHENTICATED")

    def test_negative_recovery_start_rejected(self):
        result=review(self.rows,self.baseline,self.samples,started=-1,now=126)
        self.assertEqual(result["status"],"UNVERIFIED")
        self.assertFalse(result["release_authorized"])
