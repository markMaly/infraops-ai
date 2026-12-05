"""Runtime lifecycle flows with simulated device transports, real case transitions."""
import json
import os
import time
import unittest
from unittest.mock import Mock, patch
import test_upgrade_v232 as legacy
from resolver.maintenance_recovery import maintenance_target_key
from resolver.network_auto import network_target_key,network_operation_matches
from resolver.docker_recovery import docker_operation_matches
from resolver.service_recovery import service_operation_identity
from resolver.infrastructure_knowledge import repair_runbook_classification

class DeviceRecoveryFlows(unittest.TestCase):
    def flow(self,kind,target,stop=False):
        f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        f.setUp()
        self.addCleanup(f.doCleanups)
        env=f.env
        for fn in (maintenance_target_key,network_target_key,network_operation_matches,docker_operation_matches,service_operation_identity,repair_runbook_classification):
            env[fn.__name__]=fn
        env.update(resolver_maintenance_target=lambda labels:None,resolver_docker_target=lambda labels:None,resolver_network_auto_target=lambda labels:None,resolver_service_target=lambda labels:None,resolver_cloudflare_auto_target=lambda labels:None)
        selector={"maintenance":"maintenance","docker":"docker","network":"network_auto","service":"service","cloudflared":"cloudflare_auto"}[kind]
        env["resolver_"+selector+"_target"]=lambda labels:target
        # Production network dispatch revalidates the event from the current case.
        original_case=env["resolver_case"]
        def case_with_event(ident):
            case=original_case(ident)
            if case:
                import sqlite3
                with sqlite3.connect(f.db) as db:
                    case["event"]=db.execute("SELECT event FROM incidents WHERE id=?",(ident,)).fetchone()[0]
            return case
        env["resolver_case"]=case_with_event
        env["resolver_network_auto_impact"]=lambda target:True
        env["os_service_full_auto_enabled"]=lambda:True
        env["dns_probe"]=Mock()
        f.event(labels={"alertname":"enrolled test"})
        env["resolver_config"]({**env["RESOLVER_DEFAULTS"],"auto_mode":"full","emergency_stop":stop})
        f.tick()
        self.assertEqual(f.case()["phase"],"planning")
        f.due()
        f.tick()
        self.assertEqual(f.case()["phase"],"resolving")
        healthy=False
        ident="a"*64
        calls=[]
        audit=None
        def observation(*args):
            return {"status":"healthy" if healthy else "repair_candidate","sample_time":time.time(),"id":ident,"object_id":"*A"}
        env["resolver_maintenance_observe"]=observation
        env["network_auto_observe"]=observation
        env["cloudflare_auto_observe"]=observation
        env["application_health"]=lambda *args:{"status":"healthy" if healthy else "unhealthy","sample_time":time.time()}
        env["service_recovery_observe"]=lambda *args:{"status":"healthy" if healthy else "stopped","unit":target.get("unit"),"sample_time":time.time()}
        def rpc(q):
            nonlocal healthy,audit
            op=q["_ui"]
            if op=="docker_service_status":
                return {"service":target["service"],"id":ident,"running":healthy,"status":"running" if healthy else "exited"}
            if op=="list":
                return [audit] if audit else []
            calls.append(op)
            dispatch=q["dispatch_id"]
            if kind=="maintenance":
                audit={"kind":"automatic_enrolled_maintenance","request":{"selector":target["device"],"maintenance_kind":target["kind"],"resource":target["resource"],"operation":"Run fixed accepted maintenance helper"},"results":{"helper_verified":True}}
            elif kind=="network":
                audit={"kind":"automatic_access_enable","request":{"selector":target["device"],"interface":target["interface"],"operation":"Enable enrolled access port"},"before":{"object_id":"*A","disabled":True},"results":{"configuration_verified":True}}
            elif kind=="service":
                audit={"kind":"automatic_service_start","request":{"selector":target["device"],"unit":target["unit"],"operation":"Start stopped systemd service"},"results":{"process_verified":True}}
            else:
                audit={"kind":"automatic_docker_start","request":{"selector":"cloudflared" if kind=="cloudflared" else target["service"],"operation":"Start stopped container"},"before":{"id":ident,"running":False,"status":"exited"},"results":{"process_verified":True}}
            audit.update(id=dispatch,status="executed",approval_source="full_auto")
            audit["results"]["transaction_status"]="process_verified"
            healthy=True
            return {"id":dispatch,"status":"executed"}
        f.rpc.side_effect=rpc
        f.due()
        f.tick()
        if stop:
            self.assertEqual(calls,[])
            self.assertEqual(f.rows("resolver_memory"),[])
            return
        self.assertEqual(f.case()["phase"],"verifying",f.case()["detail"])
        self.assertEqual(len(calls),1)
        self.assertEqual(f.rows("resolver_memory"),[])
        f.due()
        f.tick()
        self.assertEqual(f.case()["phase"],"verification_review",f.case()["detail"])
        f.due()
        f.tick()
        self.assertEqual(f.case()["phase"],"resolved")
        self.assertEqual(len(calls),1)
        self.assertEqual(len(f.rows("resolver_memory")),1)

    def test_device_recovery_matrix(self):
        for kind,target in (
            ("docker",{"service":"loki","probe":"loki-probe"}),
            ("service",{"device":"dns1","kind":"technitium","unit":"dns.service"}),
            ("network",{"device":"sw","interface":"ether5","probe":"endpoint"}),
            ("cloudflared",{"service":"cloudflared","probe":"public"}),
            ("maintenance",{"kind":"plex","device":"nas","resource":"plex"}),
            ("maintenance",{"kind":"fibaro","device":"hc3","resource":"123"}),
            ("maintenance",{"kind":"wan","device":"core","resource":"multiwan"}),
            ("maintenance",{"kind":"certificate","device":"dns1","resource":"dns.example"}),
        ):
            with self.subTest(kind=kind,target=target),patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"0"}):
                self.flow(kind,target)

    def test_emergency_stop_blocks_device_write(self):
        with patch.dict(os.environ,{"INFRAOPS_JIRA_ENABLED":"0"}):
            self.flow("docker",{"service":"loki","probe":"loki-probe"},stop=True)
