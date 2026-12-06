import json
import os
import time
import unittest
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy
from resolver.wan_health import wan_collect,wan_snapshot
from resolver.wan_recovery import wan_recovery_diagnose
from resolver.service_recovery import service_recovery_observe
from resolver.root_cause import root_cause_candidates,prioritize_due_cases,upstream_wait_seconds

class CombinedOutageFlows(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_both_wans_unreachable_then_backup_recovers(self):
        specs=[{"id":name,"expected_active":True,"probes":[name+str(i) for i in range(3)],"dns_probe":name+"dns"} for name in ("starlink","5g")]
        binding={"primary":"starlink","backup":"5g"}
        for now in (1000,1030,1060):
            wan_collect(self.f.db,specs,lambda probe,t:(0,t),now)
        result=wan_recovery_diagnose(binding,wan_snapshot(self.f.db,1060),{"status":"healthy"})
        self.assertEqual(result["status"],"both_paths_unreachable")
        self.assertFalse(result["automatic_write"])
        wan_collect(self.f.db,specs,lambda probe,t:(int(probe.startswith("5g")),t),1090)
        result=wan_recovery_diagnose(binding,wan_snapshot(self.f.db,1090),{"status":"healthy"})
        self.assertEqual(result["status"],"primary_path_failed_backup_observed_healthy")
        self.assertFalse(result["automatic_write"])
        self.f.rpc.assert_not_called()

    def test_both_dns_servers_timeout_not_proof_of_stopped_process(self):
        for device in ("dns1","dns2"):
            target={"device":device,"kind":"technitium","unit":"dns.service","dns_server":device,"probe_domain":"test.example","expected_address":"192.168.7.36"}
            rpc=Mock(return_value={"device":device,"unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
            observed=service_recovery_observe(target,rpc,Mock(side_effect=TimeoutError))
            self.assertNotIn(observed["status"],("healthy","stopped"))
        specs=[{"id":name,"expected_active":True,"probes":[name+str(i) for i in range(3)],"dns_probe":name+"dns"} for name in ("starlink","5g")]
        for now in (1000,1030,1060):
            wan_collect(self.f.db,specs,lambda probe,t:(int(not probe.endswith("dns")),t),now)
        result=wan_recovery_diagnose({"primary":"starlink","backup":"5g"},wan_snapshot(self.f.db,1060),{"status":"healthy"})
        self.assertEqual(result["recommendation"],"diagnose_dns_without_wan_switch")
        self.assertFalse(result["automatic_write"])

    def test_cascading_outage_keeps_all_incidents_and_bounds_dependency_wait(self):
        env=self.f.env
        env.update(root_cause_candidates=root_cause_candidates,prioritize_due_cases=prioritize_due_cases,upstream_wait_seconds=upstream_wait_seconds)
        for device in ("core","switch","dns"):
            self.f.event(ident=device,fingerprint="fp-"+device,labels={"alertname":"unknown","instance":device})
        with patch.dict(os.environ,{"INFRAOPS_ALERT_DEVICE_MAP":json.dumps({d:d for d in ("core","switch","dns")}),"INFRAOPS_DEPENDENCIES":json.dumps({"dns":["switch"],"switch":["core"]})}):
            links=env["resolver_correlations"]()
            self.assertEqual({row["device"] for row in links["dns"]},{"switch","core"})
            self.assertEqual(len(self.f.rows("resolver_cases")),3)
            for _ in range(6):
                self.f.due()
                self.f.tick()
            self.assertEqual(len(self.f.rows("resolver_cases")),3)
            self.assertTrue(all(env["resolver_case"](d)["phase"]=="escalated" for d in ("core","switch","dns")))
        self.f.rpc.assert_not_called()
