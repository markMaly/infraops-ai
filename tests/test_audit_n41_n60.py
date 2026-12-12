import tempfile
import unittest
from pathlib import Path
from resolver.ai_compute_scheduler import ai_compute_scheduler_collect, ai_scheduler_claim, ai_scheduler_renew, ai_scheduler_finish, ai_compute_scheduler_snapshot
from resolver.maintenance_calendar import plan_maintenance_calendar
from resolver.cross_site_dr import cross_site_dr_collect, cross_site_dr_snapshot


class LatestAuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = str(Path(tmp.name)/"state.db")

    def test_dependency_block_propagates(self):
        items = [{"item_id":"dns1","kind":"technitium","target":"dns1","window":"a","dns_role":"dns1"},
                 {"item_id":"nuc","kind":"ubuntu","target":"nuc","window":"b","depends_on":["dns1"]}]
        windows = {"a":{"start":100,"end":200},"b":{"start":200,"end":300},"external":{"start":150,"end":180,"booked":[{"dns_role":"dns2"}]}}
        result = plan_maintenance_calendar(items, windows)
        self.assertEqual({i["item_id"] for i in result["blocked"]},{"dns1","nuc"})

    def test_job_renew_and_finish_projection(self):
        enrollment=[{"control_plane":"nuc","wol_enabled":True,"cloud_permitted":False,"idle_shutdown_protected":True}]
        jobs=[{"job_id":"j","kind":"gpu_inference","priority":"high"}]
        ready={"observed":100,"compute_ready":True,"model_ready":True,"protected_active":False}
        ai_compute_scheduler_collect(self.db,enrollment,jobs,ready,now=100)
        token=ai_scheduler_claim(self.db,"nuc","j",readiness=ready,now=100,lease_seconds=10)
        self.assertTrue(token)
        self.assertTrue(ai_scheduler_renew(self.db,"nuc","j",token,now=105,lease_seconds=20))
        self.assertFalse(ai_scheduler_renew(self.db,"nuc","j","wrong",now=106))
        self.assertTrue(ai_scheduler_finish(self.db,"nuc","j",token,"completed",now=111))
        self.assertEqual(ai_compute_scheduler_snapshot(self.db,now=112)["queued"],[])

    def test_dr_unavailable_persisted(self):
        enrollment=[{"plan_id":"dr","primary_site":"bernolakovo","secondary_site":"malachov","capabilities":{}}]
        cross_site_dr_collect(self.db,enrollment,None,None,now=100)
        result=cross_site_dr_snapshot(self.db,now=101)["plans"][0]
        self.assertEqual(result["status"],"unavailable")
        self.assertFalse(result["ready_for_failover"])
