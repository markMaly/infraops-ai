import unittest
from resolver.root_cause import root_cause_candidates

class RootCauseTests(unittest.TestCase):
    def event(self,id,device,started=100,status="firing",phase="diagnosing"):
        return dict(id=id,device=device,started=started,grafana=status,phase=phase,generation=1)
    def test_upstream_and_transitive_candidates(self):
        cases=[self.event("r","core"),self.event("s","switch",110),self.event("d","dns",120)]
        rows=root_cause_candidates(cases,{"dns":["switch"],"switch":["core"]},130)
        self.assertEqual([x["device"] for x in rows["d"]],["switch","core"])
        self.assertNotIn("r",rows)
    def test_time_alone_never_proves_dependency(self):
        cases=[self.event("r","core"),self.event("d","dns")]
        self.assertEqual(root_cause_candidates(cases,{},130),{})
    def test_stale_resolved_and_cycles(self):
        cases=[self.event("r","core",100,"resolved"),self.event("d","dns",120)]
        self.assertEqual(root_cause_candidates(cases,{"dns":["core"]},130),{})
        cases=[self.event("r","core",100),self.event("d","dns",1000)]
        self.assertEqual(root_cause_candidates(cases,{"dns":["core"]},1001),{})
        with self.assertRaises(ValueError):
            root_cause_candidates(cases,{"dns":["core"],"core":["dns"]},1001)
