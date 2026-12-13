#!/usr/bin/env python3
"""Stage V2.38: JARVIS auth shell + Intelligent Infrastructure first wave.

Auth / UI (PR #17 baseline):
- Embeds admin_browser_auth and wires session OR Bearer authorization.
- Adds /auth/login|/logout|/session|/password routes.
- Re-embeds ui/index.html (login page, no Unlock API token UX).
- Preserves INFRAOPS_INTEGRATION_ADMIN_TOKEN for machine-to-machine callers.

Intelligent Infrastructure (F1/F2/F10/F11):
- Embeds hybrid_ai_engine, intelligent_discovery, infrastructure_assistant.
- Adds /hybrid-ai, /intelligent-discovery, /infrastructure-assistant routes.
- Ensures V2.38 SQLite schema (cache/usage/discovery inventory) — read-only defaults.
- Cloud-only without GPU remains supported; no physical writes; no NUC connect.
"""
from __future__ import annotations

import argparse
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("Missing or ambiguous upgrade anchor: " + old[:80])
    return source.replace(old, new, 1)


def once_if_present(source, old, new):
    count = source.count(old)
    if count == 0:
        return source
    if count != 1:
        raise ValueError("Ambiguous upgrade anchor: " + old[:80])
    return source.replace(old, new, 1)


def flatten_module(block):
    out = []
    skipping_import = False
    for line in block.splitlines():
        stripped = line.lstrip()
        if skipping_import:
            if ")" in stripped:
                skipping_import = False
            continue
        if stripped.startswith("from __future__"):
            continue
        if stripped.startswith("from .") or stripped.startswith("from resolver."):
            indent = line[: len(line) - len(stripped)]
            if "(" in stripped and ")" not in stripped:
                skipping_import = True
            if indent:
                out.append(indent + "pass  # flattened package import")
            continue
        out.append(line)
    return "\n".join(out)


def _load(name):
    path = ROOT / "resolver" / (name + ".py")
    if not path.is_file():
        raise FileNotFoundError(name)
    return flatten_module(path.read_text(encoding="utf-8"))


AUTH_ROUTE_POST = '''
        if self.path=='/auth/login':
            try:
                require_auth_ready()
            except AuthConfigError as exc:
                return self.respond(503,json.dumps({'error':str(exc)}))
            try:
                if self.headers.get('Transfer-Encoding') is not None:
                    return self.respond(400,'{}')
                lengths=self.headers.get_all('Content-Length') or []
                if len(lengths)!=1 or not lengths[0].isdigit():
                    return self.respond(400,'{}')
                size=int(lengths[0])
                if not 0<size<=4096:
                    return self.respond(400,'{}')
                raw=self.rfile.read(size)
                body=json.loads(raw.decode('utf-8'))
                if not isinstance(body,dict):
                    return self.respond(400,'{}')
                remote=self.client_address[0] if self.client_address else None
                session=authenticate_password(str(body.get('username') or ''),str(body.get('password') or ''),remote=remote)
                next_path=safe_next_path(body.get('next'))
                secure=os.environ.get('JARVIS_COOKIE_SECURE','1')!='0'
                # BUG-FR-026 residual: reuse session TTL/username from authenticate — never re-load cfg.
                ttl=int(session.get('session_ttl_seconds') or 0)
                headers=[
                    ('Set-Cookie',session_cookie_header(session['session_id'],max_age=ttl,secure=secure)),
                    ('Set-Cookie',csrf_cookie_header(session['csrf'],max_age=ttl,secure=secure)),
                ]
                return self.respond(200,json.dumps({'ok':True,'username':session.get('username'),'csrf':session['csrf'],'next':next_path}),headers=headers)
            except AuthDenied as exc:
                return self.respond(401,json.dumps({'error':str(exc)}))
            except AuthConfigError as exc:
                return self.respond(503,json.dumps({'error':str(exc)}))
            except Exception:
                return self.respond(400,json.dumps({'error':'invalid login request'}))
        if self.path=='/auth/logout':
            cookie=self.headers.get('Cookie')
            sid=parse_cookie_header(cookie,COOKIE_NAME)
            if sid:
                revoke_session(sid)
            secure=os.environ.get('JARVIS_COOKIE_SECURE','1')!='0'
            return self.respond(200,json.dumps({'ok':True}),headers=[
                ('Set-Cookie',clear_session_cookie_header(secure=secure)),
                ('Set-Cookie',clear_csrf_cookie_header(secure=secure)),
            ])
        if self.path=='/auth/password':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                if self.headers.get('Transfer-Encoding') is not None:
                    return self.respond(400,'{}')
                lengths=self.headers.get_all('Content-Length') or []
                if len(lengths)!=1 or not lengths[0].isdigit():
                    return self.respond(400,'{}')
                size=int(lengths[0])
                if not 0<size<=4096:
                    return self.respond(400,'{}')
                body=json.loads(self.rfile.read(size).decode('utf-8'))
                if not isinstance(body,dict):
                    return self.respond(400,'{}')
                cookie=self.headers.get('Cookie')
                row=validate_session(parse_cookie_header(cookie,COOKIE_NAME),csrf=self.headers.get(CSRF_HEADER),require_csrf=True)
                if not row or not row.get('username'):
                    return self.respond(401,json.dumps({'error':'session required'}))
                change_password(row['username'],str(body.get('current_password') or ''),str(body.get('new_password') or ''))
                return self.respond(200,json.dumps({'ok':True}))
            except AuthDenied as exc:
                return self.respond(401,json.dumps({'error':str(exc)}))
            except Exception:
                return self.respond(400,json.dumps({'error':'password change failed'}))
'''

V238_INTELLIGENT_GET = '''
        if self.path.split('?',1)[0]=='/hybrid-ai':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                ensure_hybrid_ai_schema(DB)
                return self.respond(200,json.dumps(hybrid_ai_engine_snapshot(mode=(resolver_settings().get('ai_mode') if 'resolver_settings' in globals() else None),database=DB),default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'hybrid_ai_unavailable','authority':'none'}))
        if self.path.split('?',1)[0]=='/intelligent-discovery':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                ensure_discovery_schema(DB)
                catalog=discovery_catalog()
                inventory=list_discovery_inventory(DB)
                return self.respond(200,json.dumps({'catalog':catalog,'inventory':inventory,'read_only':True,'authority':'none'},default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'discovery_unavailable','authority':'none','read_only':True}))
        if self.path.split('?',1)[0]=='/infrastructure-assistant':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                return self.respond(200,json.dumps(assistant_capabilities(),default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'assistant_unavailable','authority':'none'}))
        if self.path.split('?',1)[0]=='/digital-twin-brief':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # FR-08: server-side twin briefing; never invent Confirmed from client body.
                brief=twin_brief(database=DB) if 'twin_brief' in globals() else {'ok':False,'reason':'twin_brief_unavailable','claims':[],'authority':'none','invented_data':False,'physical_writes':False}
                return self.respond(200,json.dumps(brief,default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'twin_brief_unavailable','authority':'none'}))
        if self.path.split('?',1)[0]=='/control-plane-brief':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # FR-11: server-side control-plane briefing; platform claims from snapshot only.
                ready=None
                resolver=None
                try:
                    if 'ready_snapshot' in globals():
                        ready=ready_snapshot()
                    elif 'resolver_ready' in globals():
                        ready=resolver_ready()
                except Exception:
                    ready=None
                try:
                    if 'resolver_settings' in globals():
                        resolver={'settings':resolver_settings()}
                except Exception:
                    resolver=None
                brief=control_plane_brief(ready=ready,resolver=resolver,database=DB) if 'control_plane_brief' in globals() else {'ok':False,'reason':'control_plane_brief_unavailable','claims':[],'authority':'none','invented_data':False,'physical_writes':False}
                return self.respond(200,json.dumps(brief,default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'control_plane_brief_unavailable','authority':'none'}))
        if self.path.split('?',1)[0]=='/capacity-predictions':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # BUG-FR-052: default OFF — defer to capacity_predictions_report / env gate
                # (INFRAOPS_CAPACITY_ENABLED=1). Never force enabled=True when settings missing.
                enabled=None
                try:
                    if 'resolver_settings' in globals():
                        settings=(resolver_settings() or {})
                        if 'capacity_predictions_enabled' in settings:
                            enabled=bool(settings.get('capacity_predictions_enabled'))
                except Exception:
                    enabled=None
                report=capacity_predictions_report(DB,enabled=enabled) if 'capacity_predictions_report' in globals() else {'forecasts':[],'authority':'none','invented_data':False,'enabled':False}
                return self.respond(200,json.dumps(report,default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'capacity_predictions_unavailable','authority':'none','forecasts':[],'enabled':False}))
        if self.path.split('?',1)[0]=='/incident-center':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # UX-19: unified Incident Center from existing incidents_list — no parallel DB.
                rows=incidents_list() if 'incidents_list' in globals() else []
                snap=incident_center_snapshot(rows,database=DB) if 'incident_center_snapshot' in globals() else {'ok':False,'authority':'none','invented_data':False,'error':'incident_center_unavailable'}
                return self.respond(200,json.dumps(snap,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'error':'incident_center_unavailable','authority':'none','invented_data':False}))
        if self.path.split('?',1)[0]=='/grafana-incident-health':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                health=grafana_integration_health(database=DB) if 'grafana_integration_health' in globals() else {'status':'unavailable','authority':'none','invented_data':False}
                return self.respond(200,json.dumps(health,default=str))
            except Exception:
                return self.respond(503,json.dumps({'status':'unavailable','authority':'none','invented_data':False,'infra_implication':'unknown_not_healthy'}))
        if self.path.split('?',1)[0]=='/incident-analytics':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                rows=incidents_list() if 'incidents_list' in globals() else []
                analytics=compute_incident_analytics(rows) if 'compute_incident_analytics' in globals() else {'status':'insufficient_evidence','mttr_seconds':None,'mttd_seconds':None,'invented_data':False,'authority':'none'}
                return self.respond(200,json.dumps(analytics,default=str))
            except Exception:
                return self.respond(503,json.dumps({'status':'insufficient_evidence','mttr_seconds':None,'mttd_seconds':None,'invented_data':False,'authority':'none'}))
        if self.path.split('?',1)[0]=='/homepage-incident-brief':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                rows=incidents_list() if 'incidents_list' in globals() else []
                brief=homepage_incident_brief(rows,database=DB) if 'homepage_incident_brief' in globals() else {'banner':{'tone':'unknown','headline_sk':'Nedostupné'},'authority':'none','invented_data':False}
                return self.respond(200,json.dumps(brief,default=str))
            except Exception:
                return self.respond(503,json.dumps({'banner':{'tone':'unknown','headline_sk':'Nedostupné'},'authority':'none','invented_data':False}))
        if self.path.split('?',1)[0]=='/incident-evidence-packs':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # Shared UX-19 ↔ JI-* read model — AutoResolver rows only; no second DB.
                # Distinct from V235 /incident-evidence (F145 confidence snapshot).
                rows=incidents_list() if 'incidents_list' in globals() else []
                packs=build_incident_evidence_packs(rows) if 'build_incident_evidence_packs' in globals() else {'ok':False,'packs':[],'authority':'none','invented_data':False,'parallel_db':False,'contract':'ux19_ji_shared_v1'}
                return self.respond(200,json.dumps(packs,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'packs':[],'authority':'none','invented_data':False,'parallel_db':False,'contract':'ux19_ji_shared_v1'}))
'''

V238_INTELLIGENT_POST = '''
        if self.path=='/intelligent-discovery':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                ensure_discovery_schema(DB)
                observations=body.get('observations') if isinstance(body,dict) else None
                enrollment=body.get('enrollment') if isinstance(body,dict) else None
                # Read-only discovery — observations must be supplied; never invent.
                # BUG-FR-049: client observations are invented_data; persist refuses them.
                result=discover_from_observations(observations,enrollment=enrollment)
                if result.get('status')!='unavailable' and result.get('invented_data') is not True:
                    persist_discovery_inventory(DB,result)
                return self.respond(200,json.dumps(result,default=str))
            except ValueError as exc:
                return self.respond(400,json.dumps({'error':str(exc),'authority':'none'}))
            except Exception:
                return self.respond(503,json.dumps({'error':'discovery_unavailable','authority':'none'}))
        if self.path=='/infrastructure-assistant':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                if not isinstance(body,dict) or not isinstance(body.get('question'),str):
                    return self.respond(400,json.dumps({'error':'question_required'}))
                # BUG-FR-010: never treat client inventory/incidents/telemetry as Confirmed.
                # Authoritative packs load server-side only; body payloads are ignored.
                server_inventory=None
                server_incidents=None
                try:
                    if 'list_discovery_inventory' in globals() and 'DB' in globals():
                        server_inventory=list_discovery_inventory(DB)
                except Exception:
                    server_inventory=None
                try:
                    if 'list_open_incidents' in globals() and 'DB' in globals():
                        server_incidents=list_open_incidents(DB)
                except Exception:
                    server_incidents=None
                answer=ground_answer(
                    body.get('question'),
                    inventory=server_inventory,
                    incidents=server_incidents,
                    telemetry=None,
                    evidence_packs=body.get('evidence_packs'),
                    nl_enrollment=body.get('nl_enrollment'),
                    hybrid_report=body.get('hybrid_report'),
                    evidence_authority='server',
                )
                return self.respond(200,json.dumps(answer,default=str))
            except ValueError as exc:
                return self.respond(400,json.dumps({'error':str(exc),'authority':'none'}))
            except Exception:
                return self.respond(503,json.dumps({'error':'assistant_unavailable','authority':'none'}))
'''


def _intelligent_infrastructure_modules() -> str:
    """Flatten F1/F2/F11 modules (and thin deps) for staged agent embedding."""
    parts = []
    for name in (
        # Worker helpers first — classification/nl import these (CRITICAL embed NameError).
        "worker_diagnostics",
        "worker_inputs",
        "network_protocol_transports",
        # BUG-FR-043: RouterOS CLI dispatch must survive flatten (not inert pass).
        "routeros_topology_read",
        "network_collectors",
        "change_impact",
        "architecture/ai_providers",
        "adaptive_routing",
        "chat_extensions",
        "incident_retrieval",
        "device_classification",
        "nl_investigation",
        "hybrid_ai_engine",
        "intelligent_discovery",
        "infrastructure_assistant",
        # Codex P2: runtime hook + Monitoring forecasts need these in the flatten.
        "domain/contracts/jarvis_api",
        "application/use_cases/jarvis_ai_bridge",
        "application/use_cases/capacity_predictions",
        "application/use_cases/digital_twin_brief",
        "application/use_cases/control_plane_brief",
        "application/use_cases/control_plane_healing",
        "application/use_cases/recovery_verification",
        # UX-19 Grafana Incident Intelligence (hooks → inbox → AutoResolver only).
        # Order matters: flatten strips relative imports; callees must precede callers.
        "grafana_annotation_sanitize",
        "grafana_incident_hooks",
        "grafana_incident_visibility",
        "grafana_incident_analytics",
        "grafana_alert_reconciliation",
        "grafana_incident_health",
        "incident_evidence_pack",
        "application/use_cases/grafana_incident_center",
    ):
        parts.append(_load(name))
    parts.append(
        "def migrate_v238_intelligent_infrastructure(database):\n"
        "    hybrid=ensure_hybrid_ai_schema(database)\n"
        "    discovery=ensure_discovery_schema(database)\n"
        "    return {'hybrid_ai':hybrid,'discovery':discovery,'version':'2.38','authority':'none'}\n"
    )
    return "\n".join(parts)


def patch_agent(source: str) -> str:
    # Embed auth module before Handler class.
    auth_block = _load("admin_browser_auth")
    infra_block = _intelligent_infrastructure_modules()
    if "def application_admin_authorized(" in source and "COOKIE_NAME" not in source:
        start = source.index("class Handler(")
        source = source[:start] + "\n" + auth_block + "\n" + infra_block + "\n" + source[start:]
    elif "def ensure_hybrid_ai_schema(" not in source and "class Handler(" in source:
        start = source.index("class Handler(")
        source = source[:start] + "\n" + infra_block + "\n" + source[start:]

    # Replace Bearer-only gate with session OR Bearer.
    old_gate = """    def application_admin_authorized(self):
        import hmac
        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')
        supplied=self.headers.get_all('Authorization') or []
        return self.valid() and len(admin)>=32 and len(supplied)==1 and hmac.compare_digest(supplied[0].encode(),('Bearer '+admin).encode())"""
    new_gate = """    def application_admin_authorized(self):
        return application_admin_authorized(
            host_valid=self.valid(),
            authorization_values=self.headers.get_all('Authorization') or [],
            cookie_header=self.headers.get('Cookie'),
            csrf_header=self.headers.get(CSRF_HEADER),
            method=self.command,
            origin_header=self.headers.get('Origin'),
            host_header=self.headers.get('Host'),
            sec_fetch_site=self.headers.get('Sec-Fetch-Site'),
            trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],
        )"""
    if old_gate in source:
        source = once(source, old_gate, new_gate)
    else:
        # Idempotent / alternate formatting.
        source = once_if_present(
            source,
            "def application_admin_authorized(self):\n        import hmac\n        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')",
            "def application_admin_authorized(self):\n        return application_admin_authorized(\n            host_valid=self.valid(),\n            authorization_values=self.headers.get_all('Authorization') or [],\n            cookie_header=self.headers.get('Cookie'),\n            csrf_header=self.headers.get(CSRF_HEADER),\n            method=self.command,\n            origin_header=self.headers.get('Origin'),\n            host_header=self.headers.get('Host'),\n            sec_fetch_site=self.headers.get('Sec-Fetch-Site'),\n            trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],\n        )\n        import hmac\n        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')",
        )

    # Extend respond() to accept optional Set-Cookie headers.
    # Staged V2.37 inherits source/app.py: respond(self,status,data,ctype=...).
    if "def respond(self,status,data,ctype='application/json',headers=None):" not in source and \
       "def respond(self, status, data, ctype='application/json', headers=None):" not in source:
        source = once_if_present(
            source,
            "def respond(self,status,data,ctype='application/json'):\n        self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(data.encode())",
            "def respond(self,status,data,ctype='application/json',headers=None):\n        self.send_response(status);self.send_header('Content-Type',ctype);self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');\n        for item in (headers or []):\n            self.send_header(item[0], item[1])\n        self.end_headers();self.wfile.write(data.encode())",
        )
        source = once_if_present(
            source,
            "def respond(self, status, data, ctype='application/json'):\n        self.send_response(status); self.send_header('Content-Type', ctype); self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff'); self.end_headers(); self.wfile.write(data.encode())",
            "def respond(self, status, data, ctype='application/json', headers=None):\n        self.send_response(status); self.send_header('Content-Type', ctype); self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff');\n        for item in (headers or []):\n            self.send_header(item[0], item[1])\n        self.end_headers(); self.wfile.write(data.encode())",
        )
        # Legacy / alternate compact helpers seen in some fixtures.
        source = once_if_present(
            source,
            "def respond(self, code, body='{}', content='application/json; charset=utf-8'):\n        body=body.encode(); self.send_response(code); self.send_header('Content-Type', content); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)",
            "def respond(self, code, body='{}', content='application/json; charset=utf-8', headers=None):\n        body=body.encode(); self.send_response(code); self.send_header('Content-Type', content); self.send_header('Content-Length', str(len(body)));\n        for item in (headers or []):\n            self.send_header(item[0], item[1])\n        self.end_headers(); self.wfile.write(body)",
        )
        source = once_if_present(
            source,
            "def respond(self,code,body='{}',content='application/json; charset=utf-8'):\n        body=body.encode();self.send_response(code);self.send_header('Content-Type',content);self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)",
            "def respond(self,code,body='{}',content='application/json; charset=utf-8',headers=None):\n        body=body.encode();self.send_response(code);self.send_header('Content-Type',content);self.send_header('Content-Length',str(len(body)));\n        for item in (headers or []):\n            self.send_header(item[0],item[1])\n        self.end_headers();self.wfile.write(body)",
        )

    # Public auth session GET + login page.
    source = once_if_present(
        source,
        "public=self.path in ('/health','/health/inventory','/offline.html','/manifest.webmanifest','/sw.js','/ui-icon.svg') or self.path.split('?',1)[0]=='/'",
        "if self.path.split('?',1)[0]=='/auth/session':\n"
        "            try:\n"
        "                require_auth_ready()\n"
        "            except AuthConfigError as exc:\n"
        "                return self.respond(503,json.dumps({'error':str(exc),'authenticated':False}))\n"
        "            cookie=self.headers.get('Cookie')\n"
        "            row=validate_session(parse_cookie_header(cookie,COOKIE_NAME),csrf=None,require_csrf=False)\n"
        "            if not row:\n"
        "                return self.respond(401,json.dumps({'authenticated':False}))\n"
        "            return self.respond(200,json.dumps({'authenticated':True,'username':row['username'],'csrf':row['csrf']}))\n"
        "        public=self.path in ('/health','/health/inventory','/offline.html','/manifest.webmanifest','/sw.js','/ui-icon.svg','/auth/session') or self.path.split('?',1)[0]=='/'",
    )

    # Insert auth POSTs before the admin gate on do_POST (unique first gate).
    source = once(
        source,
        "if not self.application_admin_authorized():\n            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')",
        AUTH_ROUTE_POST
        + "        if not self.application_admin_authorized():\n            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')",
    )

    # F1/F2/F11 API routes (admin-authorized; discovery/assistant remain non-mutating by default).
    if "/hybrid-ai" not in source:
        source = once_if_present(
            source,
            "if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))",
            V238_INTELLIGENT_GET
            + "        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))",
        )
        source = once_if_present(
            source,
            "if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))",
            V238_INTELLIGENT_POST
            + "            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))",
        )
        # Expand POST allow-list when present.
        source = once_if_present(
            source,
            "'/knowledge','/resolver'",
            "'/knowledge','/resolver','/intelligent-discovery','/infrastructure-assistant'",
        )

    # Re-embed JARVIS UI assets.
    nodes = [
        n
        for n in ast.parse(source).body
        if isinstance(n, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "HTML" for t in n.targets)
    ]
    if len(nodes) == 1:
        n = nodes[0]
        lines = source.splitlines(keepends=True)
        pwa = (
            "HTML = "
            + repr((ROOT / "ui" / "index.html").read_text(encoding="utf-8"))
            + "\n"
            "JARVIS_MANIFEST = "
            + repr((ROOT / "ui" / "manifest.webmanifest").read_text(encoding="utf-8"))
            + "\n"
            "JARVIS_SW = "
            + repr((ROOT / "ui" / "sw.js").read_text(encoding="utf-8"))
            + "\n"
            "JARVIS_ICON = "
            + repr((ROOT / "ui" / "icon.svg").read_text(encoding="utf-8"))
            + "\n"
            "JARVIS_OFFLINE = "
            + repr((ROOT / "ui" / "offline.html").read_text(encoding="utf-8"))
            + "\n"
        )
        lines[n.lineno - 1 : n.end_lineno] = [pwa]
        source = "".join(lines)

    source = once_if_present(
        source,
        '"version":"2.37"',
        '"version":"2.38"',
    )
    source = once_if_present(source, "'version': '2.37'", "'version': '2.38'")
    source = once_if_present(source, '"version": "2.37"', '"version": "2.38"')
    return source


def patch_executor(source: str) -> str:
    return once_if_present(source, '"version":"2.37"', '"version":"2.38"')


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("agent")
    parser.add_argument("executor")
    parser.add_argument("output")
    args = parser.parse_args(argv)
    out = Path(args.output)
    out.mkdir(mode=0o700)
    agent = Path(args.agent).read_text(encoding="utf-8")
    executor = Path(args.executor).read_text(encoding="utf-8")
    (out / "app.py").write_text(patch_agent(agent), encoding="utf-8")
    (out / "executor.py").write_text(patch_executor(executor), encoding="utf-8")
    for name in ("app.py", "executor.py"):
        (out / name).chmod(0o600)


if __name__ == "__main__":
    main()
