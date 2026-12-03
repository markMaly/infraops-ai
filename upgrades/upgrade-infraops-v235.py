#!/usr/bin/env python3
"""Stage V2.35 self-contained agent changes; no live service calls."""
import argparse
import ast
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
def once(source, old, new):
    if source.count(old)!=1:
        raise ValueError("Missing or ambiguous upgrade anchor: "+old[:80])
    return source.replace(old,new,1)
def patch_agent(source):
    source=once(source,'"version":"2.34"','"version":"2.35"')
    begin='# BEGIN RESOLVER V232\\n'.replace('\\n','\n')
    end='# END RESOLVER V232\\n'.replace('\\n','\n')
    a=source.index(begin)+len(begin)
    b=source.index(end,a)
    source=source[:a]+(ROOT/'resolver/runtime.py').read_text().expandtabs(4)+'\n'+source[b:]
    source=once(source,"'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()","'bytes':p.stat().st_size,'modified':p.stat().st_mtime,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()")
    modules=[]
    for name in ["credential_store","integration_profiles","integration_service","integration_checks","integration_http_adapters","integration_ssh_adapter","integration_registry","jira_sync","topology_memory","topology_inventory","local_ai_probe","worker_supervisor","root_cause","topology_graph","topology_changes","config_drift","infrastructure_knowledge","runbook_learning","adaptive_routing","autonomous_registry","change_impact","incident_retrieval","digital_twin","capacity_prediction","desired_state","recovery_readiness","ai_quality","service_recovery","network_recovery"]:
        block=(ROOT/'resolver'/ (name+'.py')).read_text()
        modules.append('\n'.join(line for line in block.splitlines() if not line.startswith('from .')))
    globals_block="INTEGRATION_CHECKS = None\nINTEGRATION_CHECKS_LOCK = threading.Lock()\ndef integration_context():\n    global INTEGRATION_CHECKS\n    key = os.environ.get('INFRAOPS_CREDENTIAL_KEY')\n    if not key:\n        raise RuntimeError('Credential encryption key not configured')\n    with INTEGRATION_CHECKS_LOCK:\n        if INTEGRATION_CHECKS is None:\n            service = IntegrationService(DB, key.encode('ascii'))\n            enrollment = json.loads(os.environ.get('INFRAOPS_INTEGRATION_ENROLLMENT', '[]'))\n            INTEGRATION_CHECKS = build_connection_checks(service, enrollment)\n        return INTEGRATION_CHECKS.service, INTEGRATION_CHECKS\n\ndef integration_worker():\n    while True:\n        try:\n            if os.environ.get('INFRAOPS_INTEGRATION_PERIODIC') == '1':\n                _, checks = integration_context()\n                checks.check_all()\n        except Exception:\n            pass\n        time.sleep(300)\n\n"
    handler="    def integration_settings(self, body=None):\n        import hmac\n        admin = os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN', '')\n        supplied = self.headers.get('Authorization', '')\n        if len(admin) < 32 or not hmac.compare_digest(supplied.encode(), ('Bearer ' + admin).encode()):\n            return self.respond(403, '{\"error\":\"Integration administrator authorization required\"}')\n        try:\n            service, checks = integration_context()\n            if isinstance(body, dict) and body.get('action') == 'test':\n                if set(body) != {'action','integration','device'}:\n                    raise ValueError('Invalid test request')\n                result = checks.check(body['integration'], body['device'])\n            else:\n                result = service.settings() if body is None else service.change(body)\n                if body is not None:\n                    checks.invalidate(body['integration'], body['device'])\n                for profile in result['profiles']:\n                    profile['connection'] = checks.status(profile['integration'], profile['device'])\n            return self.respond(200, json.dumps(result))\n        except ValueError:\n            return self.respond(400, '{\"error\":\"Invalid integration configuration\"}')\n        except Exception:\n            return self.respond(503, '{\"error\":\"Integration service unavailable\"}')\n\n"
    source=once(source,'class Handler(', '\n'+'\n'.join(modules)+'\n'+globals_block+'\nclass Handler(')
    source=once(source,'    def do_GET(self):',handler+'    def do_GET(self):')
    source=once(source,"            if self.path=='/resolver': return self.respond(200,json.dumps(resolver_config(body)))","            if self.path=='/resolver':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                return self.respond(200,json.dumps(resolver_config(body)))")
    source=once(source,"        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))","        if self.path=='/integrations':\n            if not self.valid(): return self.respond(403, '{}')\n            return self.integration_settings()\n        if self.path=='/recovery-readiness':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(recovery_snapshot(DB) if os.environ.get('INFRAOPS_RECOVERY_ENABLED')=='1' else []))\n        if self.path=='/compliance':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(compliance_snapshot(DB) if os.environ.get('INFRAOPS_COMPLIANCE_ENABLED')=='1' else {'checks':[],'history':[],'authority':'none'}))\n        if self.path=='/ai-quality':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(ai_quality_snapshot(DB)))\n        if self.path=='/capacity':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(capacity_snapshot(DB) if os.environ.get('INFRAOPS_CAPACITY_ENABLED')=='1' else []))\n        if self.path=='/topology':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(digital_twin_snapshot(DB)))\n        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))")
    source=once(source,"'/knowledge','/resolver')","'/knowledge','/resolver','/integrations','/resolver-local-test','/topology-simulate','/ai-feedback')")
    source=once(source,"            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))","            if self.path=='/integrations': return self.integration_settings(body)\n            if self.path=='/ai-feedback':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                if not isinstance(body,dict) or set(body)!={'attempt','verdict'}: return self.respond(400,'{}')\n                record_ai_feedback(DB,body['attempt'],body['verdict'])\n                return self.respond(200,json.dumps({'status':'recorded'}))\n            if self.path=='/topology-simulate':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                if not isinstance(body,dict) or set(body)!={'target','scope'}: return self.respond(400,'{}')\n                return self.respond(200,json.dumps(simulate_twin_change(body['target'],body['scope'])))\n            if self.path=='/resolver-local-test':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization',''), 'Bearer '+admin): return self.respond(403,'{}')\n                if body!={}: return self.respond(400,'{}')\n                return self.respond(200,json.dumps(resolver_test_local_backend()))\n            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))")
    source=once(source,"    threading.Thread(target=incident_worker,daemon=True).start()","    threading.Thread(target=integration_worker,daemon=True).start()\n    threading.Thread(target=topology_inventory_worker,daemon=True).start()\n    threading.Thread(target=capacity_worker,daemon=True).start()\n    threading.Thread(target=compliance_worker,daemon=True).start()\n    threading.Thread(target=recovery_readiness_worker,daemon=True).start()\n    supervisor=WorkerSupervisor({'incident':incident_worker,'jira':resolver_jira_worker},resolver_worker_restarted)\n    threading.Thread(target=supervisor.run,daemon=True).start()")
    nodes=[n for n in ast.parse(source).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='HTML' for t in n.targets)]
    if len(nodes)!=1: raise ValueError('HTML assignment missing')
    n=nodes[0]; lines=source.splitlines(keepends=True)
    lines[n.lineno-1:n.end_lineno]=['HTML = '+repr((ROOT/'ui/index.html').read_text())+'\n']
    result=''.join(lines)
    compile(result,'app.py','exec')
    return result
def patch_executor(source):
    guard=(ROOT/'resolver/executor_guard.py').read_text()
    anchor="def decide(ident,action,source='manual'):"
    source=once(source,anchor,guard+"\n"+anchor+"\n    if executor_stop_active():\n        return {'status':'blocked','error':'Executor emergency stop active'}")
    projection=(ROOT/'resolver/routeros_topology_read.py').read_text()
    source=once(source,anchor,projection+"\n"+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'routeros_topology_read':\n        return routeros_topology_dispatch(q)\n    if op == 'ssh_read':")
    compliance=(ROOT/'resolver/routeros_compliance_read.py').read_text()
    source=once(source,anchor,compliance+'\n'+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'routeros_compliance_read':\n        return routeros_compliance_dispatch(q)\n    if op == 'ssh_read':")
    link_read=(ROOT/'resolver/routeros_link_read.py').read_text()
    source=once(source,anchor,link_read+'\n'+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'routeros_link_read':\n        return routeros_link_dispatch(q)\n    if op == 'ssh_read':")
    compile(source,'executor.py','exec')
    return source

def main():
    p=argparse.ArgumentParser();p.add_argument('agent',type=Path);p.add_argument('executor',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    outputs={'app.py':patch_agent(a.agent.read_text()),'executor.py':patch_executor(a.executor.read_text())}
    compile(outputs['executor.py'],'executor.py','exec')
    a.output.mkdir(mode=0o700)
    for name,content in outputs.items():
        path=a.output/name;path.touch(mode=0o600,exist_ok=False);path.write_text(content)
if __name__=='__main__': main()
