"""Synthetic telemetry modeled on a dual-WAN, dual-DNS home infrastructure.

No captured production data or secrets; all addresses use documentation ranges.
Real parsers and SQLite, simulated HTTP/RPC boundaries only.
"""
import io
import json
import os
import time
import unittest
from urllib.parse import urlsplit,parse_qs
from unittest.mock import patch,Mock
import test_upgrade_v232 as legacy
from resolver.wan_health import wan_collect,wan_snapshot,wan_probe_sample
from resolver.wan_recovery import wan_recovery_diagnose
from resolver.application_health import application_health
from resolver.service_recovery import service_recovery_observe,service_recovery_enrollment,match_service_recovery
from resolver.root_cause import root_cause_candidates,prioritize_due_cases

class TelemetryReplay(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.samples={}
        self.stamp=1000
        self.specs=[{"id":name,"expected_active":True,"probes":[name+"-"+p for p in ("icmp-a","icmp-b","https")],"dns_probe":name+"-dns"} for name in ("starlink","teltonika-5g")]
        self.binding={"primary":"starlink","backup":"teltonika-5g"}
        p=patch("urllib.request.OpenerDirector.open",side_effect=self.http)
        p.start()
        self.addCleanup(p.stop)
        p=patch("socket.socket.connect",side_effect=AssertionError("Live network prohibited"))
        p.start()
        self.addCleanup(p.stop)

    def http(self,request,**kwargs):
        url=urlsplit(request.full_url)
        self.assertEqual(url.hostname,"prometheus")
        query=parse_qs(url.query)["query"][0]
        matches=[name for name in self.samples if 'instance='+json.dumps(name) in query]
        self.assertEqual(len(matches),1,query)
        name=matches[0]
        value,stamp=self.samples[name]
        job="infraops-wan" if 'job="infraops-wan"' in query else "infraops-application"
        rows=[{"metric":{"job":job,"instance":name,"module":"blackbox","infraops_sample":kind},"value":[self.stamp,str(v)]} for kind,v in (("value",value),("timestamp",stamp))]
        return io.BytesIO(json.dumps({"status":"success","data":{"resultType":"vector","result":rows}}).encode())

    def collect(self,stamp,primary,backup,dns=True):
        self.stamp=stamp
        for spec,up in zip(self.specs,(primary,backup)):
            for name in spec["probes"]:
                self.samples[name]=(int(up),stamp)
            self.samples[spec["dns_probe"]]=(int(up and dns),stamp)
        wan_collect(self.f.db,self.specs,wan_probe_sample,stamp)
        return wan_recovery_diagnose(self.binding,wan_snapshot(self.f.db,stamp),{"status":"healthy"})

    def test_wan_timeline_healthy_degraded_total_outage_recovered(self):
        self.assertEqual(self.collect(1000,True,True)["status"],"primary_path_healthy")
        for t in (1030,1060,1090):
            result=self.collect(t,False,True)
        self.assertEqual(result["status"],"primary_path_failed_backup_observed_healthy")
        for t in (1120,1150,1180):
            result=self.collect(t,False,False)
        self.assertEqual(result["status"],"both_paths_unreachable")
        self.assertFalse(result["automatic_write"])
        self.assertEqual(self.collect(1210,True,True)["status"],"primary_path_healthy")
        self.assertEqual(self.collect(1240,True,True,False)["status"],"dns_failure_suspected")
        self.f.rpc.assert_not_called()

    def test_monitoring_probes_stale_then_fresh(self):
        for service in ("grafana","prometheus","plex","fibaro","cloudflared"):
            with self.subTest(service=service):
                self.stamp=1000
                self.samples[service]=(0,1000)
                self.assertEqual(application_health(service,990,1000)["status"],"unhealthy")
                self.assertEqual(application_health(service,1000,1001)["status"],"unknown")
                self.stamp=1005
                self.samples[service]=(1,1005)
                self.assertEqual(application_health(service,1000,1005)["status"],"healthy")
                self.assertEqual(application_health(service,1000,1200)["status"],"unknown")

    def test_dual_dns_exact_enrollment_wrong_answer_and_recovery(self):
        entries=[{"instance":f"dns{i}:9100","device":f"dns{i}","kind":"technitium","dns_server":f"dns{i}","probe_domain":"monitor.example","expected_address":"192.0.2.25","unit":"dns.service"} for i in (1,2)]
        enrollment=service_recovery_enrollment(entries)
        for target in entries:
            labels={"instance":target["instance"],"alertname":"InfraOps Technitium stopped","infraops_action":"recover_technitium"}
            self.assertEqual(match_service_recovery(labels,enrollment),target)
            rpc=Mock(return_value={"device":target["device"],"unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
            dns=Mock(return_value={"server":target["dns_server"],"rcode":0,"truncated":False,"answers":["192.0.2.99"]})
            # Active process + wrong/truncated DNS ⇒ process_active (restart path), not unknown.
            self.assertEqual(service_recovery_observe(target,rpc,dns)["status"],"process_active")
            dns.return_value["answers"]=["192.0.2.25"]
            self.assertEqual(service_recovery_observe(target,rpc,dns)["status"],"healthy")
            dns.return_value["truncated"]=True
            self.assertEqual(service_recovery_observe(target,rpc,dns)["status"],"process_active")

    def test_correlated_alert_storm_replay_preserves_individual_episodes(self):
        env=self.f.env
        env.update(root_cause_candidates=root_cause_candidates,prioritize_due_cases=prioritize_due_cases)
        devices=("ccr2004","crs310-server","crs310-living","dns1","dns2","nuc","qnap","fibaro","cloudflared")
        deps={"crs310-server":["ccr2004"],"crs310-living":["ccr2004"],"dns1":["crs310-server"],"dns2":["crs310-living"],"nuc":["crs310-server"],"qnap":["crs310-server"],"fibaro":["crs310-living"],"cloudflared":["nuc"]}
        stamp=time.time()-60
        with patch.dict(os.environ,{"INFRAOPS_ALERT_DEVICE_MAP":json.dumps({d:d for d in devices}),"INFRAOPS_DEPENDENCIES":json.dumps(deps),"INFRAOPS_JIRA_ENABLED":"0"}):
            for i,device in enumerate(devices):
                self.f.event(ident=device,fingerprint="fp-"+device,received=stamp+i,labels={"alertname":"Device connectivity degraded","instance":device})
                self.f.event(ident=device+"-duplicate",fingerprint="fp-"+device,received=stamp+i+1,labels={"alertname":"Device connectivity degraded","instance":device})
            links=env["resolver_correlations"]()
            self.assertIn("ccr2004",{r["device"] for r in links["dns1"]})
            self.assertIn("nuc",{r["device"] for r in links["cloudflared"]})
            self.assertEqual(len(self.f.rows("resolver_cases")),len(devices))
            self.assertEqual(len(self.f.rows("resolver_episodes")),len(devices))
            for device in devices:
                self.f.event("resolved",ident=device+"-recovery",fingerprint="fp-"+device,received=stamp+30)
            self.assertTrue(all(env["resolver_case"](d)["grafana"]=="resolved" for d in devices))
            self.assertEqual(len(self.f.rows("resolver_episodes")),len(devices))
        self.f.rpc.assert_not_called()
