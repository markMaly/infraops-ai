import unittest
from resolver.native_health_checker import classify,validate,check

def profile(kind,roles):
    return {"kind":kind,"origin":"https://metrics.example","accepted":True,"capacity_limit":85 if kind=="plex" else None,"series":[{"role":r,"labels":({"job":"infraops-nas","device":"nas","resource":"pool" if r in ("pool","capacity") else "disk"} if kind=="plex" else {"job":"health","instance":str(i)})} for i,r in enumerate(roles)]}

class NativeCheckerTests(unittest.TestCase):
    def test_storage_inventory_and_capacity(self):
        c=profile("plex",["pool","capacity","disk"])
        self.assertEqual(classify(c,[(1,100),(70,100),(1,100)],110),"healthy")
        for values in ([1,85,1],[1,70,0],[0,70,1]):
            self.assertEqual(classify(c,[(v,100) for v in values],110),"blocked")
        c["series"].pop()
        with self.assertRaises(ValueError):validate(c)
    def test_fibaro_dependencies_veto(self):
        c=profile("fibaro",["dependency","dependency","application"])
        self.assertEqual(classify(c,[(1,100),(1,100),(0,100)],110),"dependencies_healthy_qa_failed")
        self.assertEqual(classify(c,[(1,100),(0,100),(0,100)],110),"blocked")
        self.assertEqual(classify(c,[(1,100),(1,100),(1,100)],110),"healthy")
    def test_wan_requires_backup_and_management(self):
        c=profile("wan",["primary"]*3+["backup"]*3+["client","management","backup_route"])
        def state(values):
            return classify(c,[(v,100) for v in values],110)
        self.assertEqual(state([0]*3+[1]*3+[0,1,0]),"primary_failed_backup_healthy_client_failed")
        self.assertEqual(state([0]*3+[1]*3+[1,1,1]),"client_healthy_backup_active")
        self.assertEqual(state([0]*3+[1]*3+[0,0,0]),"blocked")
        self.assertEqual(state([0]*3+[1]*3+[1,1,0]),"blocked")
    def test_stale_skew_and_duplicates(self):
        c=profile("fibaro",["dependency","application"])
        self.assertEqual(classify(c,[(1,20),(0,100)],110),"blocked")
        self.assertEqual(classify(c,[(1,65),(0,100)],110),"blocked")
        c["series"][1]["labels"]=c["series"][0]["labels"]
        with self.assertRaises(ValueError):validate(c)
    def test_failed_transport_blocks(self):
        c=profile("fibaro",["dependency","application"])
        def fail(*args):
            raise TimeoutError()
        self.assertEqual(check(c,fail,lambda:110),"blocked")
