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
def resolve_decide_anchor(source):
    """Prefer compact decide signature; accept spaced-arg production variants.

    Production executors keep multiple historical ``decide(ident, action)`` defs;
    only the final ``source='manual'`` signature is the upgrade insert anchor and
    must appear exactly once.
    """
    primary = "def decide(ident,action,source='manual'):"
    if source.count(primary) == 1:
        return primary
    alt = "def decide(ident, action, source='manual'):"
    if source.count(alt) == 1:
        return alt
    raise ValueError("Missing or ambiguous authoritative decide() upgrade anchor")
def _decide_has_source_param(node):
    return any(arg.arg == "source" for arg in node.args.args)
def select_authoritative_decide(tree):
    """Return the runtime-authoritative decide() FunctionDef.

    Python keeps the last binding. Production V2.33/V2.34 executors embed several
    historical ``decide(ident, action)`` bodies plus one final
    ``decide(ident, action, source='manual')``. Always select the last binding;
    a historical alias may still be called by the authoritative function.
    """
    decides = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "decide"]
    if not decides:
        raise ValueError("Missing decide() function")
    return decides[-1], decides
def select_authoritative_dispatch(tree):
    """Resolve the installed RPC dispatcher (production ui_control or fixture dispatch).

    Reject two distinct entry points rather than silently guarding the wrong one.
    """
    dispatchers = [
        n for n in tree.body
        if isinstance(n, ast.FunctionDef) and n.name in ("dispatch", "ui_control")
    ]
    latest = {n.name: n for n in dispatchers}
    if len(latest) != 1:
        raise ValueError("Missing or ambiguous executor dispatch function")
    return next(iter(latest.values())), dispatchers
def _is_entries_load(node):
    """Match supported entry loads, including installed JSON-backed load(ident)."""
    if not isinstance(node, ast.Assign) or len(node.targets) != 1:
        return False
    target = node.targets[0]
    if not isinstance(target, ast.Name) or target.id != "e":
        return False
    value = node.value
    if isinstance(value, ast.Subscript):
        return (
            isinstance(value.value, ast.Name)
            and value.value.id == "entries"
            and isinstance(value.slice, ast.Name)
            and value.slice.id == "ident"
        )
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Name):
        return (
            value.func.id == "load"
            and len(value.args) == 1
            and not value.keywords
            and isinstance(value.args[0], ast.Name)
            and value.args[0].id == "ident"
        )
    if isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute):
        return (
            isinstance(value.func.value, ast.Name)
            and value.func.value.id == "entries"
            and value.func.attr == "get"
            and value.args
            and isinstance(value.args[0], ast.Name)
            and value.args[0].id == "ident"
        )
    return False
def _collect_entries_loads(stmts):
    found = []
    for node in stmts:
        # A nested definition does not load an entry in the enclosing decision.
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if _is_entries_load(node):
            found.append(node)
            continue
        for attr in ("body", "orelse", "finalbody"):
            child = getattr(node, attr, None)
            if isinstance(child, list):
                found.extend(_collect_entries_loads(child))
        if isinstance(node, ast.Try):
            for handler in node.handlers:
                found.extend(_collect_entries_loads(handler.body))
    return found
def inject_decide_production_fence(source):
    """Structurally inject quarantine + strict fencing after authoritative decide()'s entries load.

    Production V2.34 executors may use compact assignment, ``entries.get``,
    or the installed JSON-backed ``load(ident)`` under POLICY_LOCK,
    and may embed multiple historical decide() defs. Never patch the first match.
    Never skip a mandatory fence: partial markers fail closed; complete markers
    on the authoritative decide are idempotent.
    """
    tree = ast.parse(source)
    decide, all_decides = select_authoritative_decide(tree)
    body = ast.unparse(decide)
    has_quarantine = "executor_multi_quarantine_active()" in body
    has_fence = "Strict fencing requires a bound device adapter" in body
    if has_quarantine and has_fence:
        return source
    if has_quarantine or has_fence:
        raise ValueError(
            "Partial production fence already present in authoritative decide(); refusing silent skip"
        )
    # Historical decide bodies must remain untouched (integration wrappers / aliases).
    for prior in all_decides:
        if prior is decide:
            continue
        prior_body = ast.unparse(prior)
        if "Strict fencing requires a bound device adapter" in prior_body:
            raise ValueError(
                "Production fence found on historical decide(); refusing to patch wrong dispatcher"
            )
    loads = _collect_entries_loads(decide.body)
    if not loads:
        raise ValueError(
            "Missing authoritative decide() entries load (e = load(ident), entries[ident] or entries.get(ident)) for production fence"
        )
    if len(loads) > 1:
        raise ValueError("Ambiguous authoritative decide() entries load for production fence")
    load = loads[0]
    lines = source.splitlines(keepends=True)
    load_line = lines[load.lineno - 1]
    indent = load_line[: len(load_line) - len(load_line.lstrip())]
    block = (
        f"{indent}if action != 'reject' and executor_multi_quarantine_active():\n"
        f"{indent}    return {{'status':'blocked','error':'Multi-step write quarantine active'}}\n"
        f"{indent}if production_fence_required() and action != 'reject' and "
        f"(action != 'approve' or e.get('kind') != 'bound_service_restart'):\n"
        f"{indent}    return {{'status':'blocked','error':'Strict fencing requires a bound device adapter'}}\n"
    )
    end = getattr(load, "end_lineno", None) or load.lineno
    lines.insert(end, block)
    result = "".join(lines)
    compile(result, "executor.py", "exec")
    return result
def ensure_decide_stop_gate(source, anchor):
    """Ensure authoritative decide() begins with executor_stop_active gate (idempotent)."""
    tree = ast.parse(source)
    decide, _all = select_authoritative_decide(tree)
    body = decide.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    if body and isinstance(body[0], ast.If) and "executor_stop_active()" in ast.unparse(body[0]):
        return source
    # Only rewrite the unique authoritative def line (historical decide(ident, action) preserved).
    if source.count(anchor) != 1:
        raise ValueError("Authoritative decide() anchor not unique for stop gate")
    gate = (
        "    if executor_stop_active():\n"
        "        return {'status':'blocked','error':'Executor emergency stop active'}\n"
    )
    return once(source, anchor, anchor + "\n" + gate.rstrip("\n"))
def flatten_module(block):
    """Drop package-relative imports for flattened agent/executor globals.

    Indented ``from .`` lines are replaced with ``pass`` so ``else:`` / ``try:``
    bodies that only contained a relative import stay syntactically valid.
    Top-level relative imports are removed entirely.
    """
    out=[]
    for line in block.splitlines():
        if line.lstrip().startswith('from __future__'):
            continue
        if line.lstrip().startswith('from .'):
            indent=line[:len(line)-len(line.lstrip())]
            if indent:
                out.append(indent+'pass  # flattened package import')
            continue
        out.append(line)
    return '\n'.join(out)
def patch_agent(source):
    source=once(source,'"version":"2.34"','"version":"2.35"')
    begin='# BEGIN RESOLVER V232\\n'.replace('\\n','\n')
    end='# END RESOLVER V232\\n'.replace('\\n','\n')
    a=source.index(begin)+len(begin)
    b=source.index(end,a)
    runtime=flatten_module((ROOT/'resolver/runtime.py').read_text(encoding='utf-8')).expandtabs(4)
    source=source[:a]+runtime+'\n'+source[b:]
    source=once(source,"'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()","'bytes':p.stat().st_size,'modified':p.stat().st_mtime,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()")
    modules=[]
    for name in ["credential_store","integration_profiles","integration_service","integration_checks","integration_http_adapters","integration_ssh_adapter","integration_registry","jira_sync","topology_memory","topology_inventory","local_ai_probe","ai_power","worker_supervisor","root_cause","incident_correlation","topology_graph","topology_changes","config_drift","infrastructure_knowledge","knowledge_bridge","runbook_learning","adaptive_routing","autonomous_registry","change_impact","incident_retrieval","digital_twin","capacity_prediction","desired_state","recovery_readiness","recovery_scenarios","ai_quality","service_recovery","network_recovery","wan_health","nas_health","fibaro_health","monitoring_evidence","monitoring_direct_health","application_health","synthetic_journeys","docker_recovery","executor_guard","recovery_orchestration","recovery_strategy","forward_recovery","troubleshooting","repair_planner","network_auto","wan_recovery","wan_route_recovery","wan_controller_recovery","nas_recovery","fibaro_recovery","cloudflare_recovery","certificate_health","preventive_maintenance","problem_management","rca_engine","log_correlation","rca_review","cloudflare_auto","maintenance_recovery","learning_quality","metric_correlation","predictive_prevention","preventive_remediation","problem_lifecycle","domain/contracts/provider_inference","architecture/ai_providers","infrastructure/transports/provider_http","local_ai_benchmark","continuous_learning","model_registry","training_privacy","cloud_prompt_privacy","auto_policy","repair_transaction","rollback_snapshot_store","rollback_engine","transaction_recovery","agent_orchestrator","decision_supervisor","reliability_engineering","autonomy_control","decision_audit","event_timeline","device_classification","zyxel_wifi","wifi_rf_optimizer","port_intelligence","multiwan_intelligence","connectivity_investigation","fibaro_twin","smarthome_integration_health","netatmo_heating","smarthome_dependency_recovery","smarthome_battery","smarthome_dashboard","raspberry_pi_fleet","dns_live_probe","technitium_fleet","nuc_control_plane","qnap_storage","plex_media","hdhomerun_tv","site_architecture","malachov_integration","remote_site_agent","cross_site_connectivity","distributed_incidents","cross_site_dr","personalized_awareness","nl_investigation","personal_dashboard","infrastructure_briefing","voice_interface","maintenance_calendar","local_ai_hardware","ai_compute_scheduler","infra_model_evaluation","local_model_finetune","engineering_backlog","infrastructure_evolution","continuous_inspection","hidden_problem_detection","root_cause_discovery","diagnostic_workflow_selection","incident_evidence_confidence","recovery_eligibility","operator_config","worker_diagnostics","worker_inputs","mikrotik_router_health","mikrotik_physical_acceptance","mikrotik_port_recovery","mikrotik_poe_recovery","mikrotik_config_drift_recovery","mikrotik_script_recovery","mikrotik_management_path","wan_autonomous_healing","offline_independence","platform_reliability","advanced_diagnostics","operational_memory_advanced","infrastructure_simulation","personal_automation"]:
        block=(ROOT/'resolver'/ (name+'.py')).read_text(encoding='utf-8')
        modules.append(flatten_module(block))
    probe_source='\n'.join((ROOT/'resolver'/name).read_text(encoding='utf-8') for name in ('integration_http_adapters.py','integration_ssh_adapter.py','jira_sync.py'))
    modules.append('INTEGRATION_PROBE_SOURCE = '+repr(probe_source))
    globals_block="INTEGRATION_CHECKS = None\nINTEGRATION_CHECKS_LOCK = threading.Lock()\ndef integration_context():\n    global INTEGRATION_CHECKS\n    key = os.environ.get('INFRAOPS_CREDENTIAL_KEY')\n    if not key:\n        raise RuntimeError('Credential encryption key not configured')\n    with INTEGRATION_CHECKS_LOCK:\n        if INTEGRATION_CHECKS is None:\n            service = IntegrationService(DB, key.encode('ascii'))\n            enrollment = json.loads(os.environ.get('INFRAOPS_INTEGRATION_ENROLLMENT', '[]'))\n            INTEGRATION_CHECKS = build_connection_checks(service, enrollment)\n        return INTEGRATION_CHECKS.service, INTEGRATION_CHECKS\n\ndef integration_worker():\n    while True:\n        try:\n            if os.environ.get('INFRAOPS_INTEGRATION_PERIODIC') == '1':\n                _, checks = integration_context()\n                checks.check_all()\n        except Exception:\n            pass\n        time.sleep(300)\n\n"
    handler="    def integration_settings(self, body=None):\n        import hmac\n        admin = os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN', '')\n        supplied = self.headers.get('Authorization', '')\n        if len(admin) < 32 or not hmac.compare_digest(supplied.encode(), ('Bearer ' + admin).encode()):\n            return self.respond(403, '{\"error\":\"Integration administrator authorization required\"}')\n        try:\n            service, checks = integration_context()\n            if isinstance(body, dict) and body.get('action') == 'test':\n                if set(body) != {'action','integration','device'}:\n                    raise ValueError('Invalid test request')\n                result = checks.check(body['integration'], body['device'])\n            else:\n                result = service.settings() if body is None else service.change(body)\n                if body is not None:\n                    checks.invalidate(body['integration'], body['device'])\n                for profile in result['profiles']:\n                    profile['connection'] = checks.status(profile['integration'], profile['device'])\n            return self.respond(200, json.dumps(result))\n        except ValueError:\n            return self.respond(400, '{\"error\":\"Invalid integration configuration\"}')\n        except Exception:\n            return self.respond(503, '{\"error\":\"Integration service unavailable\"}')\n\n"
    source=once(source,'class Handler(', '\n'+'\n'.join(modules)+'\n'+globals_block+'\nclass Handler(')
    source=once(source,'    def do_GET(self):',handler+"    def respond_public_shell(self,data,ctype):\n        self.send_response(200)\n        self.send_header('Content-Type',ctype)\n        self.send_header('Cache-Control','public, max-age=300')\n        self.send_header('X-Content-Type-Options','nosniff')\n        self.end_headers()\n        self.wfile.write(data.encode())\n\n"+'    def do_GET(self):')
    source=once(source,"            if self.path=='/resolver': return self.respond(200,json.dumps(resolver_config(body)))","            if self.path=='/resolver':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                return self.respond(200,json.dumps(resolver_config(body)))")
    source=once(source,"        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))","        if self.path=='/integrations':\n            if not self.valid(): return self.respond(403, '{}')\n            return self.integration_settings()\n        if self.path=='/recovery-readiness':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(recovery_snapshot(DB) if os.environ.get('INFRAOPS_RECOVERY_ENABLED')=='1' else []))\n        if self.path=='/compliance':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(compliance_snapshot(DB) if os.environ.get('INFRAOPS_COMPLIANCE_ENABLED')=='1' else {'checks':[],'history':[],'authority':'none'}))\n        if self.path=='/ai-power':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            try: return self.respond(200,json.dumps(ai_power_snapshot(DB)))\n            except Exception: return self.respond(503,'{}')\n        if self.path=='/model-registry':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            try: return self.respond(200,json.dumps(local_model_registry_snapshot(DB)))\n            except Exception: return self.respond(503,'{}')\n        if self.path=='/knowledge-review':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            try: return self.respond(200,json.dumps(knowledge_reviewable(DB)))\n            except Exception: return self.respond(503,'{}')\n        if self.path=='/ai-quality':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(ai_quality_snapshot(DB)))\n        if self.path=='/continuous-learning':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            settings=resolver_settings()\n            local=settings.get('local_model') or os.environ.get('INFRAOPS_LOCAL_AI_MODEL','')\n            return self.respond(200,json.dumps({'enabled':os.environ.get('INFRAOPS_CONTINUOUS_LEARNING_ENABLED')=='1','local':feedback_audit(DB,{'local':local}),'cloud':[feedback_model_assessment(DB,'cloud',settings[stage+'_model'],stage) for stage in ('analysis','resolution','verification')]}))\n        if self.path=='/local-ai-benchmark':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(benchmark_snapshot(DB)))\n        if self.path=='/jira-problem-lifecycle':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(problem_lifecycle_snapshot(DB)))\n        if self.path=='/predictive-prevention':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(prevention_snapshot(DB) if os.environ.get('INFRAOPS_PREDICTIVE_PREVENTION_ENABLED')=='1' else []))\n        if self.path=='/learning-quality':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(learning_review_summary(DB)))\n        if self.path=='/rca-review':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(rca_reviewable(DB)))\n        if self.path=='/preventive-advisory':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(preventive_advisory_snapshot(DB) if os.environ.get('INFRAOPS_MAINTENANCE_ENABLED')=='1' and os.environ.get('INFRAOPS_PREDICTIVE_PREVENTION_ENABLED')=='1' else []))\n        if self.path=='/maintenance':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(maintenance_snapshot(DB) if os.environ.get('INFRAOPS_MAINTENANCE_ENABLED')=='1' else []))\n        if self.path=='/certificate-health':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(certificate_snapshot(DB) if os.environ.get('INFRAOPS_CERTIFICATE_HEALTH_ENABLED')=='1' else []))\n        if self.path=='/fibaro-health':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(fibaro_health_snapshot(DB) if os.environ.get('INFRAOPS_FIBARO_HEALTH_ENABLED')=='1' else {'controllers':[],'history':[],'authority':'none'}))\n        if self.path=='/nas-health':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(nas_snapshot(DB) if os.environ.get('INFRAOPS_NAS_HEALTH_ENABLED')=='1' else {'resources':[],'history':[],'authority':'none'}))\n        if self.path=='/wan-health':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(wan_snapshot(DB) if os.environ.get('INFRAOPS_WAN_HEALTH_ENABLED')=='1' else []))\n        if self.path=='/device-classification':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(device_classification_snapshot(DB) if os.environ.get('INFRAOPS_DEVICE_CLASSIFICATION_ENABLED')=='1' else {'devices':[],'authority':'none','auto_enroll':False}))\n        if self.path=='/zyxel-wifi':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(zyxel_wifi_snapshot(DB) if os.environ.get('INFRAOPS_ZYXEL_WIFI_ENABLED')=='1' else {'sites':[],'authority':'none'}))\n        if self.path=='/wifi-rf':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(wifi_rf_snapshot(DB) if os.environ.get('INFRAOPS_WIFI_RF_ENABLED')=='1' else {'sites':[],'authority':'none','automatic_apply':False}))\n        if self.path=='/port-intelligence':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(port_intelligence_snapshot(DB) if os.environ.get('INFRAOPS_PORT_INTELLIGENCE_ENABLED')=='1' else {'ports':[],'authority':'none','direct_physical_attachment_confirmed':False}))\n        if self.path=='/multiwan-intelligence':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(multiwan_snapshot(DB) if os.environ.get('INFRAOPS_MULTIWAN_INTEL_ENABLED')=='1' else {'paths':{},'recommendations':[],'authority':'none','overwrites_multiwan_v10':False}))\n        if self.path=='/connectivity-investigation':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(connectivity_snapshot(DB) if os.environ.get('INFRAOPS_CONNECTIVITY_INVESTIGATION_ENABLED')=='1' else {'investigations':[],'authority':'none'}))\n        if self.path=='/fibaro-twin':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(fibaro_twin_snapshot(DB) if os.environ.get('INFRAOPS_FIBARO_TWIN_ENABLED')=='1' else {'controllers':[],'authority':'none','privacy':{'names_retained':False,'values_retained':False,'cloud_safe':True}}))\n        if self.path=='/smarthome-health':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(smarthome_health_snapshot(DB) if os.environ.get('INFRAOPS_SMARTHOME_HEALTH_ENABLED')=='1' else {'integrations':[],'authority':'none'}))\n        if self.path=='/netatmo-heating':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(netatmo_heating_snapshot(DB) if os.environ.get('INFRAOPS_NETATMO_HEATING_ENABLED')=='1' else {'homes':[],'history':[],'authority':'none','writes_enabled':False}))\n        if self.path=='/capacity':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(capacity_snapshot(DB) if os.environ.get('INFRAOPS_CAPACITY_ENABLED')=='1' else []))\n        if self.path=='/topology':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(digital_twin_snapshot(DB)))\n        if self.path=='/synthetic-journeys':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            try:\n                enrollment=json.loads(os.environ.get('INFRAOPS_SYNTHETIC_JOURNEYS','[]'))\n                def reader(probe,after,now):\n                    return application_health(probe,after,now)\n                return self.respond(200,json.dumps(synthetic_journey_snapshot(enrollment,reader,time.time()-120)))\n            except Exception:\n                return self.respond(503,'{}')\n        if self.path=='/agent-capabilities':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps({'agents':agent_capability_registry(),'profiles':agent_profiles(),'authority':'none'}))\n        if self.path=='/reliability':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            try:\n                deps=json.loads(os.environ.get('INFRAOPS_DEPENDENCIES','{}'))\n                return self.respond(200,json.dumps({'spofs':detect_spofs(deps,json.loads(os.environ.get('INFRAOPS_CRITICAL_DEVICES','[]')),json.loads(os.environ.get('INFRAOPS_MANAGEMENT_DEVICES','[]')),json.loads(os.environ.get('INFRAOPS_MONITORING_DEVICES','[]')),json.loads(os.environ.get('INFRAOPS_RECOVERY_DEVICES','[]'))),'authority':'none'}))\n            except Exception:\n                return self.respond(503,'{}')\n        if self.path=='/event-timeline':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            try: return self.respond(200,json.dumps(event_timeline(DB,time.time()-86400)))\n            except Exception: return self.respond(503,'{}')\n        if self.path=='/decision-audit':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(decision_audit_snapshot(DB)))\n        if self.path=='/forward-recovery':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(forward_recovery_snapshot(DB)))\n        if self.path=='/rollback-status':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(production_rollback_status()))\n        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))")
    source=once(source,"'/knowledge','/resolver')","'/knowledge','/resolver','/integrations','/operator-config','/resolver-local-test','/topology-simulate','/ai-feedback','/rca-review','/knowledge-review','/model-registry','/remote-site-observations')")
    source=once(source,"        if self.path=='/integrations':\n            if not self.valid(): return self.respond(403, '{}')\n            return self.integration_settings()\n","        if self.path=='/integrations':\n            if not self.valid(): return self.respond(403, '{}')\n            return self.integration_settings()\n        if self.path=='/operator-config':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            try: return self.respond(200,json.dumps(operator_config_request(DB)))\n            except Exception: return self.respond(503,'{}')\n")
    source=once(source,"            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))","            if self.path=='/integrations': return self.integration_settings(body)\n            if self.path=='/operator-config':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                try: return self.respond(200,json.dumps(operator_config_request(DB,body)))\n                except ValueError: return self.respond(400,json.dumps({'error':'Invalid operator config'}))\n                except Exception: return self.respond(503,'{}')\n            if self.path=='/rca-review':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                return self.respond(200,json.dumps(rca_review(DB,body)))\n            if self.path=='/model-registry':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                try: return self.respond(200,json.dumps(model_registry_request(DB,body)))\n                except ValueError: return self.respond(400,'{}')\n                except Exception: return self.respond(503,'{}')\n            if self.path=='/knowledge-review':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                try: return self.respond(200,json.dumps(knowledge_feedback_request(DB,body)))\n                except ValueError: return self.respond(400,'{}')\n                except KnowledgeRevisionConflict: return self.respond(409,'{}')\n                except Exception: return self.respond(503,'{}')\n            if self.path=='/ai-feedback':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                if not isinstance(body,dict) or set(body)!={'attempt','verdict'}: return self.respond(400,'{}')\n                record_ai_feedback(DB,body['attempt'],body['verdict'])\n                return self.respond(200,json.dumps({'status':'recorded'}))\n            if self.path=='/topology-simulate':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n                if not isinstance(body,dict) or set(body)!={'target','scope'}: return self.respond(400,'{}')\n                return self.respond(200,json.dumps(simulate_twin_change(body['target'],body['scope'])))\n            if self.path=='/resolver-local-test':\n                import hmac\n                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n                if len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization',''), 'Bearer '+admin): return self.respond(403,'{}')\n                if body!={}: return self.respond(400,'{}')\n                return self.respond(200,json.dumps(resolver_test_local_backend()))\n            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))")
    source=once(source,"    threading.Thread(target=incident_worker,daemon=True).start()","    threading.Thread(target=integration_worker,daemon=True).start()\n    threading.Thread(target=topology_inventory_worker,daemon=True).start()\n    threading.Thread(target=capacity_worker,daemon=True).start()\n    threading.Thread(target=compliance_worker,daemon=True).start()\n    threading.Thread(target=recovery_readiness_worker,daemon=True).start()\n    threading.Thread(target=wan_health_worker,daemon=True).start()\n    threading.Thread(target=nas_health_worker,daemon=True).start()\n    threading.Thread(target=fibaro_health_worker,daemon=True).start()\n    threading.Thread(target=device_classification_worker,daemon=True).start()\n    threading.Thread(target=zyxel_wifi_worker,daemon=True).start()\n    threading.Thread(target=wifi_rf_worker,daemon=True).start()\n    threading.Thread(target=port_intelligence_worker,daemon=True).start()\n    threading.Thread(target=multiwan_intelligence_worker,daemon=True).start()\n    threading.Thread(target=fibaro_twin_worker,daemon=True).start()\n    threading.Thread(target=smarthome_health_worker,daemon=True).start()\n    threading.Thread(target=netatmo_heating_worker,daemon=True).start()\n    threading.Thread(target=smarthome_dependency_worker,daemon=True).start()\n    threading.Thread(target=smarthome_battery_worker,daemon=True).start()\n    threading.Thread(target=smarthome_dashboard_worker,daemon=True).start()\n    threading.Thread(target=raspberry_pi_fleet_worker,daemon=True).start()\n    threading.Thread(target=technitium_fleet_worker,daemon=True).start()\n    threading.Thread(target=nuc_control_plane_worker,daemon=True).start()\n    threading.Thread(target=qnap_storage_worker,daemon=True).start()\n    threading.Thread(target=plex_media_worker,daemon=True).start()\n    threading.Thread(target=hdhomerun_tv_worker,daemon=True).start()\n    threading.Thread(target=site_architecture_worker,daemon=True).start()\n    threading.Thread(target=malachov_integration_worker,daemon=True).start()\n    threading.Thread(target=remote_site_agent_worker,daemon=True).start()\n    threading.Thread(target=cross_site_connectivity_worker,daemon=True).start()\n    threading.Thread(target=distributed_incidents_worker,daemon=True).start()\n    threading.Thread(target=cross_site_dr_worker,daemon=True).start()\n    threading.Thread(target=personalized_awareness_worker,daemon=True).start()\n    threading.Thread(target=nl_investigation_worker,daemon=True).start()\n    threading.Thread(target=personal_dashboard_worker,daemon=True).start()\n    threading.Thread(target=infrastructure_briefing_worker,daemon=True).start()\n    threading.Thread(target=voice_interface_worker,daemon=True).start()\n    threading.Thread(target=maintenance_calendar_worker,daemon=True).start()\n    threading.Thread(target=local_ai_hardware_worker,daemon=True).start()\n    threading.Thread(target=ai_compute_scheduler_worker,daemon=True).start()\n    threading.Thread(target=infra_model_evaluation_worker,daemon=True).start()\n    threading.Thread(target=local_model_finetune_worker,daemon=True).start()\n    threading.Thread(target=engineering_backlog_worker,daemon=True).start()\n    threading.Thread(target=infrastructure_evolution_worker,daemon=True).start()\n    threading.Thread(target=continuous_inspection_worker,daemon=True).start()\n    threading.Thread(target=hidden_problem_detection_worker,daemon=True).start()\n    threading.Thread(target=root_cause_discovery_worker,daemon=True).start()\n    threading.Thread(target=diagnostic_workflow_selection_worker,daemon=True).start()\n    threading.Thread(target=incident_evidence_confidence_worker,daemon=True).start()\n    threading.Thread(target=recovery_eligibility_worker,daemon=True).start()\n    threading.Thread(target=mikrotik_router_health_worker,daemon=True).start()\n    threading.Thread(target=mikrotik_port_recovery_worker,daemon=True).start()\n    threading.Thread(target=mikrotik_poe_recovery_worker,daemon=True).start()\n    threading.Thread(target=mikrotik_config_drift_worker,daemon=True).start()\n    threading.Thread(target=mikrotik_script_recovery_worker,daemon=True).start()\n    threading.Thread(target=mikrotik_management_path_worker,daemon=True).start()\n    threading.Thread(target=wan_autonomous_healing_worker,daemon=True).start()\n    threading.Thread(target=offline_independence_worker,daemon=True).start()\n    threading.Thread(target=platform_reliability_worker,daemon=True).start()\n    threading.Thread(target=advanced_diagnostics_worker,daemon=True).start()\n    threading.Thread(target=operational_memory_advanced_worker,daemon=True).start()\n    threading.Thread(target=infrastructure_simulation_worker,daemon=True).start()\n    threading.Thread(target=personal_automation_worker,daemon=True).start()\n    threading.Thread(target=certificate_health_worker,daemon=True).start()\n    threading.Thread(target=preventive_maintenance_worker,daemon=True).start()\n    threading.Thread(target=predictive_prevention_worker,daemon=True).start()\n    threading.Thread(target=local_ai_benchmark_worker,daemon=True).start()\n    supervisor=WorkerSupervisor({'incident':incident_worker,'jira':resolver_jira_worker},resolver_worker_restarted,heartbeat=resolver_supervisor_heartbeat_age,limits={'incident':600,'jira':600},on_stale=resolver_worker_stalled)\n    globals()['RESOLVER_SUPERVISOR_HEALTH']=supervisor.snapshot\n    threading.Thread(target=supervisor.run,daemon=True).start()")
    # Retain handles for auxiliary workers. Report termination without starting
    # a competing consumer or guessing whether an interrupted write is safe.
    import re
    source,count=re.subn(r"(?m)^    threading.Thread\(target=([a-z_]+_worker),daemon=True\).start\(\)$",r"    start_observed_worker('\1',\1)",source)
    if count<40:
        raise ValueError("Missing auxiliary worker startup registrations")
    source=once(source,'class Handler(', """AUXILIARY_WORKERS={}
AUXILIARY_WORKERS_LOCK=threading.Lock()
def start_observed_worker(name,target):
    with AUXILIARY_WORKERS_LOCK:
        if name in AUXILIARY_WORKERS:
            raise RuntimeError('Duplicate worker registration')
        thread=threading.Thread(target=target,name='infraops-'+name,daemon=True)
        thread.start()
        AUXILIARY_WORKERS[name]=thread

def auxiliary_worker_health():
    with AUXILIARY_WORKERS_LOCK:
        return {name:{'status':'alive_unverified' if thread.is_alive() else 'terminated'} for name,thread in AUXILIARY_WORKERS.items()}

class Handler(""")
    # All M13–M27 workers are registered in the single startup replacement above.
    # F78–F86 routes: extend after netatmo-heating once the M13/M14 block is present.
    source=once(
        source,
        "return self.respond(200,json.dumps(netatmo_heating_snapshot(DB) if os.environ.get('INFRAOPS_NETATMO_HEATING_ENABLED')=='1' else {'homes':[],'history':[],'authority':'none','writes_enabled':False}))\n        if self.path=='/capacity':",
        "return self.respond(200,json.dumps(netatmo_heating_snapshot(DB) if os.environ.get('INFRAOPS_NETATMO_HEATING_ENABLED')=='1' else {'homes':[],'history':[],'authority':'none','writes_enabled':False}))\n"
        "        if self.path=='/smarthome-dependency':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(smarthome_dependency_snapshot(DB) if os.environ.get('INFRAOPS_SMARTHOME_DEPENDENCY_ENABLED')=='1' else {'sites':[],'authority':'none','automatic_restart_all_devices':False}))\n"
        "        if self.path=='/smarthome-battery':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(smarthome_battery_snapshot(DB) if os.environ.get('INFRAOPS_SMARTHOME_BATTERY_ENABLED')=='1' else {'devices':[],'reminders':[],'authority':'none'}))\n"
        "        if self.path=='/smarthome-dashboard':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(smarthome_dashboard_snapshot(DB) if os.environ.get('INFRAOPS_SMARTHOME_DASHBOARD_ENABLED')=='1' else {'sites':[],'authority':'none','security_sensitive_actions_blocked':True,'autonomous_unlock':False}))\n"
        "        if self.path=='/raspberry-pi-fleet':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(raspberry_pi_snapshot(DB) if os.environ.get('INFRAOPS_RASPBERRY_PI_FLEET_ENABLED')=='1' else {'devices':[],'authority':'none','simultaneous_dns_maintenance':False}))\n"
        "        if self.path=='/technitium-fleet':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(technitium_fleet_snapshot(DB) if os.environ.get('INFRAOPS_TECHNITIUM_FLEET_ENABLED')=='1' else {'fleet':None,'authority':'none','automatic_sync':False,'blind_overwrite':False}))\n"
        "        if self.path=='/nuc-control-plane':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(nuc_control_plane_snapshot(DB) if os.environ.get('INFRAOPS_NUC_CONTROL_PLANE_ENABLED')=='1' else {'control_plane':None,'authority':'none','depends_only_on_grafana_prometheus':False}))\n"
        "        if self.path=='/qnap-storage':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(qnap_storage_snapshot(DB) if os.environ.get('INFRAOPS_QNAP_STORAGE_ENABLED')=='1' else {'devices':[],'authority':'none','automatic_rebuild':False}))\n"
        "        if self.path=='/plex-media':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(plex_media_snapshot(DB) if os.environ.get('INFRAOPS_PLEX_MEDIA_ENABLED')=='1' else {'servers':[],'authority':'none','automatic_restart':False}))\n"
        "        if self.path=='/hdhomerun-tv':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(hdhomerun_snapshot(DB) if os.environ.get('INFRAOPS_HDHOMERUN_ENABLED')=='1' else {'devices':[],'authority':'none','interrupt_active_sessions':False}))\n"
        "        if self.path=='/site-architecture':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(site_architecture_snapshot(DB) if os.environ.get('INFRAOPS_SITE_ARCHITECTURE_ENABLED')=='1' else {'sites':[],'authority':'none','identical_addressing_assumed':False}))\n"
        "        if self.path=='/malachov':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(malachov_snapshot(DB) if os.environ.get('INFRAOPS_MALACHOV_ENABLED')=='1' else {'devices':[],'site_id':'malachov','authority':'none','classify_entire_site_failed':False}))\n"
        "        if self.path=='/remote-site-agent':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(remote_site_agent_snapshot(DB,enrollment=env_json('INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT','[]'),keys=json.loads(os.environ.get('INFRAOPS_REMOTE_SITE_AGENT_KEYS','{}'))) if env_flag('INFRAOPS_REMOTE_SITE_AGENT_ENABLED') else {'agents':[],'authority':'none','automatic_write_replay':False}))\n"
        "        if self.path=='/cross-site-connectivity':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(cross_site_snapshot(DB) if os.environ.get('INFRAOPS_CROSS_SITE_ENABLED')=='1' else {'paths':[],'authority':'none'}))\n"
        "        if self.path=='/distributed-incidents':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(distributed_incidents_snapshot(DB) if os.environ.get('INFRAOPS_DISTRIBUTED_INCIDENTS_ENABLED')=='1' else {'groups':[],'local_incidents':[],'authority':'none','conflicting_cross_site_recovery':False,'globally_unique_ids':True}))\n"
        "        if self.path=='/cross-site-dr':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(cross_site_dr_snapshot(DB) if os.environ.get('INFRAOPS_CROSS_SITE_DR_ENABLED')=='1' else {'plans':[],'authority':'none','failover_enabled':False,'capacity_assumed':False}))\n"
        "        if self.path=='/personalized-awareness':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(personalized_awareness_snapshot(DB) if os.environ.get('INFRAOPS_PERSONALIZED_AWARENESS_ENABLED')=='1' else {'confirmed':[],'planned':[],'expired':[],'authority':'none','execution_authorization':False}))\n"
        "        if self.path=='/nl-investigation':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(nl_investigation_snapshot(DB) if os.environ.get('INFRAOPS_NL_INVESTIGATION_ENABLED')=='1' else {'latest':None,'authority':'none','invented_data':False}))\n"
        "        if self.path=='/personal-dashboard':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(personal_dashboard_snapshot(DB) if os.environ.get('INFRAOPS_PERSONAL_DASHBOARD_ENABLED')=='1' else {'widgets':[],'authority':'none','fake_telemetry':False,'supported_locales':['en','sk']}))\n"
        "        if self.path=='/infrastructure-briefing':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(infrastructure_briefing_snapshot(DB) if os.environ.get('INFRAOPS_INFRASTRUCTURE_BRIEFING_ENABLED')=='1' else {'briefings':[],'authority':'none','repetitive_noise_suppressed':True}))\n"
        "        if self.path=='/voice-interface':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(voice_interface_snapshot(DB) if os.environ.get('INFRAOPS_VOICE_INTERFACE_ENABLED')=='1' else {'latest':None,'authority':'none','allow_writes':False,'allow_security_actions':False}))\n"
        "        if self.path=='/maintenance-calendar':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(maintenance_calendar_snapshot(DB) if os.environ.get('INFRAOPS_MAINTENANCE_CALENDAR_ENABLED')=='1' else {'planned':[],'blocked':[],'authority':'none','simultaneous_dns_maintenance':False,'automatic_apply':False}))\n"
        "        if self.path=='/local-ai-hardware':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(local_ai_hardware_snapshot(DB) if os.environ.get('INFRAOPS_LOCAL_AI_HARDWARE_ENABLED')=='1' else {'devices':[],'authority':'none','desktop_gpu_assumed_dedicated':False}))\n"
        "        if self.path=='/ai-compute-scheduler':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(ai_compute_scheduler_snapshot(DB) if os.environ.get('INFRAOPS_AI_COMPUTE_SCHEDULER_ENABLED')=='1' else {'queued':[],'deferred':[],'authority':'none','interrupt_protected_work':False,'idle_shutdown_protected':True}))\n"
        "        if self.path=='/infra-model-evaluation':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(infra_model_evaluation_snapshot(DB) if os.environ.get('INFRAOPS_INFRA_MODEL_EVAL_ENABLED')=='1' else {'cases':[],'authority':'none','sensitive_exported':False}))\n"
        "        if self.path=='/local-model-finetune':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(local_model_finetune_snapshot(DB) if os.environ.get('INFRAOPS_LOCAL_MODEL_FINETUNE_ENABLED')=='1' else {'exports':[],'authority':'none','safety_policy_self_rewrite':False,'automatic_promotion':False}))\n"
        "        if self.path=='/engineering-backlog':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(engineering_backlog_snapshot(DB) if os.environ.get('INFRAOPS_ENGINEERING_BACKLOG_ENABLED')=='1' else {'proposals':[],'authority':'none','auto_modify_code':False,'auto_merge':False,'auto_deploy':False}))\n"
        "        if self.path=='/infrastructure-evolution':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(infrastructure_evolution_snapshot(DB) if os.environ.get('INFRAOPS_INFRASTRUCTURE_EVOLUTION_ENABLED')=='1' else {'plans':[],'authority':'none','hardware_specs_invented':False,'purchase_prices_invented':False}))\n"
        "        if self.path=='/continuous-inspection':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(continuous_inspection_snapshot(DB) if env_flag('INFRAOPS_CONTINUOUS_INSPECTION_ENABLED') else {'targets':[],'authority':'none','fabricated':False,'grafana_required':False}))\n"
        "        if self.path=='/hidden-problems':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(hidden_problem_snapshot(DB) if os.environ.get('INFRAOPS_HIDDEN_PROBLEM_ENABLED')=='1' else {'problems':[],'missing_monitoring_proposals':[],'authority':'none','fabricated':False}))\n"
        "        if self.path=='/root-cause-discovery':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(root_cause_discovery_snapshot(DB) if os.environ.get('INFRAOPS_ROOT_CAUSE_DISCOVERY_ENABLED')=='1' else {'discoveries':[],'authority':'none','restart_all_downstream':False}))\n"
        "        if self.path=='/diagnostic-workflow':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(diagnostic_workflow_snapshot(DB) if os.environ.get('INFRAOPS_DIAGNOSTIC_WORKFLOW_ENABLED')=='1' else {'latest':None,'authority':'none','bounded':True}))\n"
        "        if self.path=='/incident-evidence':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(incident_evidence_snapshot(DB) if os.environ.get('INFRAOPS_INCIDENT_EVIDENCE_ENABLED')=='1' else {'actions':[],'authority':'none','ai_confidence_accepted_as_physical':False}))\n"
        "        if self.path=='/recovery-eligibility':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(recovery_eligibility_snapshot(DB) if os.environ.get('INFRAOPS_RECOVERY_ELIGIBILITY_ENABLED')=='1' else {'resources':[],'authority':'none'}))\n"
        "        if self.path=='/mikrotik-router-health':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(mikrotik_router_health_snapshot(DB) if os.environ.get('INFRAOPS_MIKROTIK_ROUTER_HEALTH_ENABLED')=='1' else {'routers':[],'authority':'none','generic_reboot_first':False}))\n"
        "        if self.path=='/mikrotik-port-recovery':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(mikrotik_port_recovery_snapshot(DB) if env_flag('INFRAOPS_MIKROTIK_PORT_RECOVERY_ENABLED') else {'ports':[],'authority':'none','bounce_core_uplink':False,'bounce_management':False}))\n"
        "        if self.path=='/mikrotik-poe':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(mikrotik_poe_snapshot(DB) if env_flag('INFRAOPS_MIKROTIK_POE_ENABLED') else {'ports':[],'authority':'none','power_cycle_unknown':False}))\n"
        "        if self.path=='/mikrotik-config-drift':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(mikrotik_config_drift_snapshot(DB) if os.environ.get('INFRAOPS_MIKROTIK_CONFIG_DRIFT_ENABLED')=='1' else {'repairs':[],'blocked':[],'authority':'none','full_config_overwrite':False}))\n"
        "        if self.path=='/mikrotik-scripts':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(mikrotik_script_snapshot(DB) if os.environ.get('INFRAOPS_MIKROTIK_SCRIPT_ENABLED')=='1' else {'findings':[],'authority':'none','ai_generated_script_execution':False}))\n"
        "        if self.path=='/mikrotik-management-path':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(mikrotik_management_path_snapshot(DB) if os.environ.get('INFRAOPS_MIKROTIK_MGMT_PATH_ENABLED')=='1' else {'executors':[],'authority':'none'}))\n"
        "        if self.path=='/wan-autonomous':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(wan_autonomous_snapshot(DB) if os.environ.get('INFRAOPS_WAN_AUTONOMOUS_ENABLED')=='1' else {'authority':'none','competing_controller':False,'replay_queued_physical_writes':False}))\n"
        "        if self.path=='/offline-independence':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(offline_independence_snapshot(DB) if os.environ.get('INFRAOPS_OFFLINE_INDEPENDENCE_ENABLED')=='1' else {'authority':'none','automatic_write':False}))\n"
        "        if self.path=='/platform-reliability':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(platform_reliability_snapshot(DB) if os.environ.get('INFRAOPS_PLATFORM_RELIABILITY_ENABLED')=='1' else {'authority':'none','tamper_proof_claimed':False,'automatic_write':False}))\n"
        "        if self.path=='/advanced-diagnostics':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(advanced_diagnostics_snapshot(DB) if os.environ.get('INFRAOPS_ADVANCED_DIAGNOSTICS_ENABLED')=='1' else {'authority':'none','reexecutes_physical_operations':False,'automatic_write':False}))\n"
        "        if self.path=='/operational-memory':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(operational_memory_advanced_snapshot(DB) if os.environ.get('INFRAOPS_OPERATIONAL_MEMORY_ADVANCED_ENABLED')=='1' else {'authority':'none','authorizes_physical_execution':False,'automatic_write':False}))\n"
        "        if self.path=='/infrastructure-simulation':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(infrastructure_simulation_snapshot(DB) if os.environ.get('INFRAOPS_INFRASTRUCTURE_SIMULATION_ENABLED')=='1' else {'authority':'none','physical_acceptance_evidence':False,'automatic_write':False}))\n"
        "        if self.path=='/personal-automation':\n            import hmac\n            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n            return self.respond(200,json.dumps(personal_automation_snapshot(DB) if os.environ.get('INFRAOPS_PERSONAL_AUTOMATION_ENABLED')=='1' else {'authority':'none','execution_authorization':False,'automatic_write':False}))\n"
        "        if self.path=='/capacity':",
    )
    # All F78–F158 and F105–F140 routes are registered by the single replacement above.
    nodes=[n for n in ast.parse(source).body if isinstance(n,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='HTML' for t in n.targets)]
    if len(nodes)!=1: raise ValueError('HTML assignment missing')
    n=nodes[0]; lines=source.splitlines(keepends=True)
    # JARVIS shell + PWA assets are embedded so the agent stays self-contained.
    pwa=(
        'HTML = '+repr((ROOT/'ui/index.html').read_text(encoding='utf-8'))+'\n'
        'JARVIS_MANIFEST = '+repr((ROOT/'ui/manifest.webmanifest').read_text(encoding='utf-8'))+'\n'
        'JARVIS_SW = '+repr((ROOT/'ui/sw.js').read_text(encoding='utf-8'))+'\n'
        'JARVIS_ICON = '+repr((ROOT/'ui/icon.svg').read_text(encoding='utf-8'))+'\n'
        'JARVIS_OFFLINE = '+repr((ROOT/'ui/offline.html').read_text(encoding='utf-8'))+'\n'
    )
    lines[n.lineno-1:n.end_lineno]=[pwa]
    source=''.join(lines)
    source=once(
        source,
        "if self.path.split('?',1)[0]=='/': return self.respond(200,HTML,'text/html; charset=utf-8')",
        "if self.path.split('?',1)[0]=='/': return self.respond(200,HTML,'text/html; charset=utf-8')\n"
        "        if self.path=='/offline.html': return self.respond_public_shell(JARVIS_OFFLINE,'text/html; charset=utf-8')\n"
        "        if self.path=='/manifest.webmanifest': return self.respond_public_shell(JARVIS_MANIFEST,'application/manifest+json; charset=utf-8')\n"
        "        if self.path=='/sw.js': return self.respond(200,JARVIS_SW,'application/javascript; charset=utf-8')\n"
        "        if self.path=='/ui-icon.svg': return self.respond_public_shell(JARVIS_ICON,'image/svg+xml; charset=utf-8')"
    )
    # Machine ingress must not depend on the browser Origin allowlist.
    # Authenticate the signed body before any observation is persisted.
    source=once(source,'    def do_POST(self):',"""    def remote_observation_post(self):
        if not self.valid() or self.headers.get('Origin') is not None:
            return self.respond(403,'{}')
        try:
            if self.headers.get('Transfer-Encoding') is not None:
                return self.respond(400,'{}')
            lengths=self.headers.get_all('Content-Length') or []
            if len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit():
                return self.respond(400,'{}')
            size=int(lengths[0])
            if not 0<size<=20000 or self.headers.get_content_type()!='application/json':
                return self.respond(400,'{}')
            if not env_flag('INFRAOPS_REMOTE_SITE_AGENT_ENABLED'):
                return self.respond(404,'{}')
            raw=self.rfile.read(size)
            if len(raw)!=size:
                return self.respond(400,'{}')
            body=json.loads(raw)
            result=remote_site_ingest_request(DB,body,self.headers.get('X-InfraOps-MAC',''),env_json('INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT','[]'),json.loads(os.environ.get('INFRAOPS_REMOTE_SITE_AGENT_KEYS','{}')))
            return self.respond(200,json.dumps({'accepted':True,'applied':result['applied'],'status':result['status'],'agent_id':result['agent_id'],'authority':'none'}))
        except (ValueError,TypeError,KeyError,UnicodeError):
            return self.respond(403,'{}')
        except Exception:
            return self.respond(503,'{}')

    def do_POST(self):
        if self.path=='/remote-site-observations':
            return self.remote_observation_post()""")
    # Keep exception details out of legacy browser responses; they may contain
    # credentials other than the one legacy KEY substitution covers.
    start=source.index('class Handler(')
    head,tail=source[:start],source[start:]
    tail=tail.replace("str(exc).replace(KEY,'[redacted]')","'Request unavailable'").replace("str(e).replace(KEY,'[redacted]')","'Invalid request'")
    source=head+tail
    # Default-deny application API; only static shell and minimal probes are public.
    source=once(source,'    def do_GET(self):',"""    def application_admin_authorized(self):
        import hmac
        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')
        supplied=self.headers.get_all('Authorization') or []
        return self.valid() and len(admin)>=32 and len(supplied)==1 and hmac.compare_digest(supplied[0].encode(),('Bearer '+admin).encode())

    def do_GET(self):
        if self.path=='/metrics/workers':
            if not self.application_admin_authorized():
                return self.respond(403,'{}')
            try:
                return self.respond(200,worker_monitoring_metrics({**resolver_worker_health(),**auxiliary_worker_health()},worker_failure_snapshot()),'text/plain; version=0.0.4')
            except Exception:
                return self.respond(503,'{}')
        public=self.path in ('/health','/health/inventory','/offline.html','/manifest.webmanifest','/sw.js','/ui-icon.svg') or self.path.split('?',1)[0]=='/'
        if not public and not self.application_admin_authorized():
            return self.respond(403,'{"error":"Administrator authorization required"}')""")
    source=once(source,"            return self.remote_observation_post()", """            return self.remote_observation_post()
        if not self.application_admin_authorized():
            return self.respond(403,'{"error":"Administrator authorization required"}')
        if self.headers.get('Transfer-Encoding') is not None:
            self.close_connection=True
            return self.respond(400,'{}')
        lengths=self.headers.get_all('Content-Length') or []
        if len(lengths)!=1 or not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0])>5 or not 0<int(lengths[0])<=20000 or self.headers.get_content_type()!='application/json':
            self.close_connection=True
            return self.respond(400,'{}')""")
    result=source
    compile(result,'app.py','exec')
    return result
def patch_executor(source):
    guard=(ROOT/'resolver/executor_guard.py').read_text(encoding='utf-8')
    # Keep the original local guard available, but make all executor callers use both gates.
    guard=guard.replace('def executor_stop_active():','def executor_local_stop_active():').replace('return executor_stop_active() or unified_agent_stop_active()','return executor_local_stop_active() or unified_agent_stop_active()')
    guard+='\nexecutor_stop_active=unified_executor_stop_active\n'
    anchor=resolve_decide_anchor(source)
    source=once(source,anchor,guard+"\n"+anchor)
    source=ensure_decide_stop_gate(source, anchor)
    projection=(ROOT/'resolver/routeros_topology_read.py').read_text(encoding='utf-8')
    source=once(source,anchor,projection+"\n"+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'routeros_topology_read':\n        return routeros_topology_dispatch(q)\n    if op == 'ssh_read':")
    compliance=(ROOT/'resolver/routeros_compliance_read.py').read_text(encoding='utf-8')
    source=once(source,anchor,compliance+'\n'+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'routeros_compliance_read':\n        return routeros_compliance_dispatch(q)\n    if op == 'ssh_read':")
    link_read=(ROOT/'resolver/routeros_link_read.py').read_text(encoding='utf-8')
    source=once(source,anchor,link_read+'\n'+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'routeros_link_read':\n        return routeros_link_dispatch(q)\n    if op == 'ssh_read':")
    for name in ('auto_policy','production_device_adapters','repair_transaction','rollback_engine','rollback_snapshot_store','multi_step_repair','transaction_recovery','full_auto_service','bound_service_approval','full_auto_docker','routeros_access_repair','mikrotik_physical_acceptance','enrolled_maintenance','forward_dispatch'):
        block=(ROOT/'resolver'/(name+'.py')).read_text(encoding='utf-8')
        source=once(source,anchor,flatten_module(block)+'\n'+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'full_auto_service_start':\n        return full_auto_service_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'propose_bound_ssh_service_restart':\n        return bound_service_propose(q)\n    if op == 'ssh_read':")
    source=once(source,"        if e.get('kind') == 'enrolled_device_change':","        if e.get('kind') == 'bound_service_restart':\n            return bound_service_decide(e, action, source)\n        if e.get('kind') == 'enrolled_device_change':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'full_auto_docker_start':\n        return full_auto_docker_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'full_auto_access_enable':\n        return routeros_access_repair_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'full_auto_poe_cycle':\n        return mikrotik_poe_cycle_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'full_auto_port_bounce':\n        return mikrotik_port_bounce_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'full_auto_enrolled_maintenance':\n        return enrolled_maintenance_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'multi_repair_inventory':\n        return production_multi_repair_inventory(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'repair_reconciliation_inventory':\n        return production_reconciliation_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'repair_application_ack':\n        return production_application_ack(q)\n    if op == 'ssh_read':")
    route_read=(ROOT/'resolver/routeros_wan_route_read.py').read_text(encoding='utf-8')
    source=once(source,anchor,route_read+'\n'+anchor)
    source=once(source,"    if op == 'ssh_read':","    if op == 'routeros_wan_route_read':\n        return routeros_wan_route_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"            result['service'] = enrolled_service_state(config)","            result['unit'] = enrolled_unit(config)\n            result['service'] = enrolled_service_state(config)")
    source=inject_decide_production_fence(source)
    source=once(source,"    if op == 'ssh_read':","    if op == 'multi_repair_audit':\n        return production_multi_repair_audit(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'multi_repair':\n        return production_multi_repair_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'multi_repair_reconcile':\n        return production_multi_reconcile_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'multi_repair_readiness':\n        return production_multi_readiness(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'forward_recovery_step':\n        return production_forward_step_dispatch(q)\n    if op == 'ssh_read':")
    source=once(source,"    if op == 'ssh_read':","    if op == 'forward_recovery_readiness':\n        return production_forward_readiness(q)\n    if op == 'ssh_read':")
    # Wrap the authoritative RPC dispatcher (installed ui_control or fixture dispatch).
    tree=ast.parse(source)
    node, _all_dispatch = select_authoritative_dispatch(tree)
    if not node.body:
        raise ValueError('Authoritative executor dispatch() has empty body')
    # Idempotent: skip when admission gates already lead the dispatcher.
    first=node.body[0]
    if isinstance(first,ast.Expr) and isinstance(first.value,ast.Constant) and isinstance(first.value.value,str):
        if len(node.body) < 2:
            raise ValueError('Authoritative executor dispatch() body incomplete')
        first=node.body[1]
    if not (isinstance(first,ast.If) and 'executor_rpc_admitted' in ast.unparse(first)):
        lines=source.splitlines(keepends=True)
        indent=' '*first.col_offset
        lines.insert(first.lineno-1,indent+"if not isinstance(q,dict) or not executor_rpc_admitted(q.get('_ui')):\n"+indent+"    return {'status':'blocked','error':'RPC admission policy denied operation'}\n"+indent+"if not executor_rpc_stop_admitted(q.get('_ui')):\n"+indent+"    return {'status':'blocked','error':'Executor emergency stop active or unavailable'}\n")
        source=''.join(lines)
    compile(source,'executor.py','exec')
    return source

def main():
    p=argparse.ArgumentParser();p.add_argument('agent',type=Path);p.add_argument('executor',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    outputs={'app.py':patch_agent(a.agent.read_text(encoding='utf-8')),'executor.py':patch_executor(a.executor.read_text(encoding='utf-8'))}
    compile(outputs['executor.py'],'executor.py','exec')
    a.output.mkdir(mode=0o700)
    for name,content in outputs.items():
        path=a.output/name;path.touch(mode=0o600,exist_ok=False);path.write_text(content,encoding='utf-8')
if __name__=='__main__': main()
