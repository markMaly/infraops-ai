"""Isolated real HTTP transport integration: normalized inbox, AI, Jira.

External Jira origin validation is not weakened: only the test instance is
redirected to a loopback fake. No production service or credentials are used.
"""
import json
import os
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy
from resolver.jira_sync import JiraHistory
from resolver.adaptive_routing import adaptive_route,adaptive_report_valid
from resolver.runbook_learning import runbook_performance
from resolver.cloud_prompt_privacy import cloud_diagnostic_prompt

class SocketIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        exec(compile((legacy.ROOT/"resolver/runtime.py").read_text(encoding="utf-8"),"runtime.py","exec"),self.env)
        for fn in legacy._RESERVATION_GLOBALS:
            self.env[fn.__name__]=fn
        self.env.update(adaptive_route=adaptive_route,adaptive_report_valid=adaptive_report_valid,runbook_performance=runbook_performance,cloud_diagnostic_prompt=cloud_diagnostic_prompt,KEY="synthetic",reserve_cost=Mock(),settle_cost=Mock())
        self.env['eligible_replacement_for_inference']=Mock(side_effect=lambda _db, _capability, _backend, **kwargs: kwargs['configured'])
        self.env['eligible_model_for_inference']=Mock(side_effect=lambda _db, model, _capability, _backend, **kwargs: model)
        calls=self.calls=[]
        issues=self.issues=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_POST(self):
                body=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append((self.path,body))
                if self.path=="/v1/chat/completions":
                    result={"choices":[{"finish_reason":"stop","message":{"content":"Local diagnostic evidence requires independent verification and operator review."}}]}
                elif self.path=="/rest/api/3/search/jql":
                    result={"issues":issues,"isLast":True}
                elif self.path=="/rest/api/3/issue":
                    issues.append({"key":"OPS-1","fields":{"status":{"statusCategory":{"key":"new"}}}})
                    result={"key":"OPS-1"}
                elif self.path=="/rest/api/3/issue/OPS-1/comment":
                    result={"id":"1"}
                else:
                    self.send_error(404)
                    return
                raw=json.dumps(result).encode()
                self.send_response(200)
                self.send_header("Content-Type","application/json")
                self.send_header("Content-Length",str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
        server=ThreadingHTTPServer(("127.0.0.1",0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join,2)
        self.addCleanup(server.shutdown)
        origin="http://127.0.0.1:"+str(server.server_port)
        client=JiraHistory("https://example.atlassian.net","OPS","fixture@example.invalid","fixture-token")
        client.origin=origin # Test only. Production constructor still requires TLS Jira Cloud.
        self.env["resolver_jira_client"]=lambda:client
        settings=dict(self.env["RESOLVER_DEFAULTS"],ai_mode="local_only",auto_mode="full")
        self.env["resolver_settings"]=lambda:dict(settings)
        p=patch.dict(os.environ,{"INFRAOPS_LOCAL_AI_URL":origin+"/v1","INFRAOPS_LOCAL_AI_MODEL":"fixture","INFRAOPS_AI_LOCAL_PROVIDER":"openai_compat","INFRAOPS_AI_CLOUD_PROVIDER":"null","INFRAOPS_JIRA_ENABLED":"1","INFRAOPS_JIRA_WRITE_ENABLED":"1","INFRAOPS_JIRA_OPEN_ON_FIRING":"1","INFRAOPS_JIRA_ISSUE_TYPE_ID":"10001","INFRAOPS_AI_POWER_ENABLED":"0","INFRAOPS_CONTINUOUS_LEARNING_ENABLED":"0"})
        p.start()
        self.addCleanup(p.stop)
    def test_normalized_alert_ai_and_jira_http_no_duplicate_ticket(self):
        stamp=time.time()-5
        self.f.event(received=stamp,labels={"alertname":"Unknown test alert"})
        self.env["resolver_jira_open"]()
        self.f.tick()
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.env["resolver_jira_publish"]()
        self.env["resolver_jira_publish"]()
        paths=[p for p,_ in self.calls]
        self.assertIn("/v1/chat/completions",paths)
        self.assertEqual(paths.count("/rest/api/3/issue"),1)
        self.assertEqual(paths.count("/rest/api/3/issue/OPS-1/comment"),1)
        self.f.rpc.assert_not_called()
        self.env["reserve_cost"].assert_not_called()
        self.assertEqual(self.f.rows("jira_delivery")[0][2],"sent")
        self.assertEqual(self.f.rows("resolver_memory"),[])
