"""Integration of the real agent tick and durable plan with mocked device RPC."""
import os
import json
import time
import unittest
from unittest.mock import patch
import test_upgrade_v232 as legacy
from resolver.cloudflare_auto import cloudflare_auto_enrollment,match_cloudflare_auto,cloudflare_auto_observe
from resolver.cloudflare_recovery import cloudflare_recovery_enrollment
from resolver.repair_planner import build_repair_plan,ensure_repair_plan,repair_plan_transition,advance_repair_plan
from resolver.recovery_orchestration import recovery_target,reserve_recovery_target,settle_recovery_reservation,recovery_reservation_schema,acknowledge_recovery_reservation

class CloudflareRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.env=self.f.env
        for fn in (cloudflare_auto_enrollment,match_cloudflare_auto,cloudflare_auto_observe,cloudflare_recovery_enrollment,build_repair_plan,ensure_repair_plan,repair_plan_transition,advance_repair_plan,recovery_target,reserve_recovery_target,settle_recovery_reservation):
            self.env[fn.__name__]=fn
        self.uuid="12345678-1234-1234-1234-123456789abc"
        self.labels={"alertname":"InfraOps Cloudflare tunnel unhealthy","instance":"t","tunnel_id":self.uuid}
        self.diag={"instance":"t","tunnel_id":self.uuid,"origin_probe":"origin","dns_probe":"dns","tls_probe":"tls","public_probe":"public"}
        self.running=False
        self.dispatch=None
        self.env["application_health"]=lambda p,a:{"status":"healthy" if self.running or p in ("origin","dns") else "unhealthy","sample_time":max(time.time(),a+.01)}
        self.f.rpc.side_effect=self.rpc
        p=patch.dict(os.environ,{"INFRAOPS_CLOUDFLARE_RECOVERY_ENABLED":"1","INFRAOPS_CLOUDFLARE_AUTO_ENABLED":"1","INFRAOPS_CLOUDFLARE_AUTO_ENROLLMENT":json.dumps([{"instance":"t","tunnel_id":self.uuid,"service":"cloudflared","expected_enabled":True}]),"INFRAOPS_CLOUDFLARE_RECOVERY_ENROLLMENT":json.dumps([self.diag]),"INFRAOPS_JIRA_ENABLED":"0"})
        p.start()
        self.addCleanup(p.stop)
    def rpc(self,q):
        if q["_ui"]=="docker_service_status":
            return {"service":"cloudflared","id":"a"*64,"running":self.running,"status":"running" if self.running else "exited"}
        if q["_ui"]=="cloudflare_diagnostics":
            return {"result":{"id":self.uuid,"status":"healthy" if self.running else "down"}}
        if q["_ui"]=="full_auto_docker_start":
            self.assertEqual(q["expected_id"],"a"*64)
            self.dispatch=q["dispatch_id"]
            self.running=True
            return {"id":self.dispatch,"status":"executed"}
        if q["_ui"]=="list":
            return [{"id":self.dispatch,"status":"executed","kind":"automatic_docker_start","request":{"selector":"cloudflared"},"before":{"id":"a"*64}}]
        if q['_ui']=='repair_application_ack':
            self.assertEqual(q['dispatch_id'],self.dispatch)
            self.assertEqual(q['target'],'docker:cloudflared')
            return {'status':'application_verified','target':q['target'],'dispatch_id':q['dispatch_id']}
        raise AssertionError(q)
    def prepare(self):
        self.f.event(labels=self.labels,received=time.time()-5)
        self.f.phase("resolving")
        self.f.due()
    def test_full_lifecycle(self):
        self.prepare()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"verifying")
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.assertEqual(len(self.f.rows("resolver_memory")),1)
        self.assertEqual(self.f.rows("recovery_reservations")[0][-1],"awaiting_executor_ack")
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"resolved")
        self.assertEqual(self.f.rows("recovery_reservations")[0][-1],"awaiting_executor_ack")
        self.f.tick()
        self.assertEqual(self.f.rows("recovery_reservations"),[])
        self.assertEqual(sum(call.args[0]["_ui"]=="full_auto_docker_start" for call in self.f.rpc.call_args_list),1)
    def test_safe_mode_no_write(self):
        self.prepare()
        with legacy.connect(self.f.db) as db:
            db.execute("INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",(json.dumps({**self.env["RESOLVER_DEFAULTS"],"auto_mode":"safe"}),))
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertIsNone(self.dispatch)
