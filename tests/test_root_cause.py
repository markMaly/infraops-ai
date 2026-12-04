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

class SchedulingTests(unittest.TestCase):
    def test_upstream_priority_and_no_suppression(self):
        from resolver.root_cause import prioritize_due_cases
        rows=[dict(id="child",generation=1,phase="diagnosing",next_at=1),dict(id="parent",generation=1,phase="resolving",next_at=2)]
        links={"child":[dict(incident="parent",generation=1)]}
        self.assertEqual([x["id"] for x in prioritize_due_cases(rows,links)],["parent","child"])
        rows[0]["phase"]="verifying"
        self.assertEqual(prioritize_due_cases(rows,links)[0]["id"],"child")
    def test_hold_is_bounded_and_never_replays_attempt(self):
        from resolver.root_cause import upstream_wait_seconds
        case=dict(phase="resolving",grafana="firing",started=100,attempts=0,operation=None)
        parents=[dict(active_repair=True)]
        self.assertEqual(upstream_wait_seconds(case,parents,200),20)
        self.assertEqual(upstream_wait_seconds(case,parents,220),0)
        self.assertEqual(upstream_wait_seconds(dict(case,attempts=1),parents,110),0)
        self.assertEqual(upstream_wait_seconds(case,[dict(active_repair=False)],110),0)
