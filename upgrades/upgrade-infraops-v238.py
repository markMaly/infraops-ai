#!/usr/bin/env python3
"""Stage V2.38: JARVIS auth shell + Intelligent Infrastructure first wave.

Auth / UI (PR #17 baseline + SEC-02/03/06):
- Embeds rbac + admin_browser_auth + access_sso; session OR Bearer with deny-by-default RBAC.
- Cloudflare Access SSO is primary browser IdP when TEAM+AUD configured (JWT every request).
- Password/TOTP browser login retained only when Access SSO is not primary (lab/migration).
- Roles admin/operator/viewer/machine; path permission checks; enrolled Access map (never auto-admin).
- Adds /auth/login|/logout|/session|/password routes (no public password-recovery endpoints).
- Re-embeds ui/index.html (Access SSO profile + secure logout; no Unlock API token UX).
- Preserves INFRAOPS_INTEGRATION_ADMIN_TOKEN for machine-to-machine callers; Grafana webhooks separate.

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


def _strip_package_imports(block: str) -> str:
    """Drop package-relative imports for flattened agent/executor globals."""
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


def _self_shadowing_stdlib_imports(tree: ast.AST) -> set[str]:
    """Names bound by ``from <mod> import <mod>`` (stdlib module self-shadow)."""
    shadowed: set[str] = set()

    class _Collect(ast.NodeVisitor):
        def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
            if node.module and node.level == 0:
                short = node.module.rsplit(".", 1)[-1]
                for alias in node.names:
                    if alias.name == short and alias.asname is None:
                        shadowed.add(short)
            self.generic_visit(node)

    _Collect().visit(tree)
    return shadowed


def _source_offset(block: str, lineno: int, col_offset: int) -> int:
    """Convert 1-based lineno + 0-based col into absolute string offset."""
    if lineno < 1:
        raise ValueError("lineno_must_be_1_based")
    lines = block.splitlines(True)
    if lineno > len(lines) + 1:
        raise ValueError("lineno_out_of_range")
    return sum(len(lines[i]) for i in range(lineno - 1)) + col_offset


def _format_kept_from_import(module: str, keep: list[ast.alias]) -> str:
    """Serialize remaining ``from <module> import …`` aliases (stable, source-like)."""
    parts: list[str] = []
    for alias in keep:
        if alias.asname:
            parts.append(f"{alias.name} as {alias.asname}")
        else:
            parts.append(alias.name)
    return f"from {module} import " + ", ".join(parts)


def _rewrite_stdlib_self_shadow_imports(block: str) -> str:
    """Keep stdlib modules bound under their module names after flatten.

    Architectural rule for the shared generated-agent globals: an embedded
    module must not rebind a stdlib *module* name to a class/attribute imported
    from that module (classic ``from datetime import datetime``). Host code such
    as ``cost_overview()`` uses ``datetime.datetime`` and breaks with
    ``AttributeError`` once the class shadows the module.

    Rewrite is local to the embedded block: keep ``import datetime`` and qualify
    former class uses as ``datetime.datetime``. This is not a host-side alias
    and not a post-embed ``import datetime`` unshadow that would break the
    embedded module.

    AUD-R5-01: apply span edits on the original source text. Do **not** round-trip
    through ``ast.unparse`` — CPython 3.12.3 vs 3.12.16 change f-string quote
    style under unparse and that alone flipped the release agent SHA in CI.
    """
    try:
        tree = ast.parse(block)
    except SyntaxError:
        return block
    shadowed = _self_shadowing_stdlib_imports(tree)
    if not shadowed:
        return block

    # Collect (start, end, replacement) on the original text; apply high→low.
    # Pass 1: ImportFrom rewrites (record spans so Name edits skip those ranges).
    edits: list[tuple[int, int, str]] = []
    import_spans: list[tuple[int, int]] = []

    for node in ast.walk(tree):
        if not isinstance(node, ast.ImportFrom):
            continue
        if not node.module or node.level != 0:
            continue
        short = node.module.rsplit(".", 1)[-1]
        if short not in shadowed:
            continue
        keep: list[ast.alias] = []
        hit = False
        for alias in node.names:
            if alias.name == short and alias.asname is None:
                hit = True
                continue
            keep.append(alias)
        if not hit:
            continue
        if getattr(node, "end_lineno", None) is None or node.end_col_offset is None:
            # Incomplete location info — refuse unparse fallback (non-hermetic).
            raise RuntimeError("flatten_self_shadow_missing_end_offsets")
        start = _source_offset(block, node.lineno, node.col_offset)
        end = _source_offset(block, node.end_lineno, node.end_col_offset)
        indent = block[block.rfind("\n", 0, start) + 1 : start]
        lines = [f"import {node.module}"]
        if keep:
            lines.append(_format_kept_from_import(node.module, keep))
        replacement = ("\n" + indent).join(lines)
        edits.append((start, end, replacement))
        import_spans.append((start, end))

    # Pass 2: qualify former class/name loads (datetime → datetime.datetime).
    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Name)
            and isinstance(node.ctx, ast.Load)
            and node.id in shadowed
        ):
            continue
        if getattr(node, "end_lineno", None) is None or node.end_col_offset is None:
            raise RuntimeError("flatten_name_missing_end_offsets")
        start = _source_offset(block, node.lineno, node.col_offset)
        end = _source_offset(block, node.end_lineno, node.end_col_offset)
        if any(s <= start < e for s, e in import_spans):
            continue
        edits.append((start, end, f"{node.id}.{node.id}"))

    if not edits:
        return block

    edits.sort(key=lambda row: row[0], reverse=True)
    out = block
    last_start = None
    for start, end, repl in edits:
        if last_start is not None and end > last_start:
            # Overlapping edits — generator must stay deterministic/fail-closed.
            raise RuntimeError("flatten_self_shadow_overlapping_edits")
        out = out[:start] + repl + out[end:]
        last_start = start
    return out


def flatten_module(block):
    stripped = _strip_package_imports(block)
    return _rewrite_stdlib_self_shadow_imports(stripped)


def _load(name):
    path = ROOT / "resolver" / (name + ".py")
    if not path.is_file():
        raise FileNotFoundError(name)
    return flatten_module(path.read_text(encoding="utf-8"))


# SEC-16 F-02: early Access JWT gate for interactive/public routes (webhooks excluded).
# Production/release fails closed when TEAM+AUD unset (origin_access_deny_reason).
ORIGIN_ACCESS_GET = '''
        if 'origin_access_gate' in globals() and not origin_access_gate(path=self.path,headers_get=self.headers,host_valid=self.valid(),client_address=self.client_address):
            _access_err=origin_access_deny_reason() if 'origin_access_deny_reason' in globals() else 'cloudflare_access_required'
            return self.respond(401,json.dumps({'error':_access_err,'hint':'Cf-Access-Jwt-Assertion'}))
'''

AUTH_ROUTE_POST = '''
        # SEC-05: endpoint rate limit before body read / expensive auth work.
        try:
            _rl_path=self.path.split('?',1)[0]
            _rl_remote=self.client_address[0] if self.client_address else None
            _rl_bucket=api_rate_bucket_for_path(_rl_path, self.command) if 'api_rate_bucket_for_path' in globals() else 'admin'
            if 'api_rate_limit_admit' in globals() and not api_rate_limit_admit(_rl_remote, _rl_bucket):
                return self.respond(429,json.dumps({'error':'rate_limited'}))
        except Exception:
            return self.respond(429,json.dumps({'error':'rate_limited'}))
        # SEC-16 F-02: Access JWT at origin for interactive POSTs (webhook path bypasses below).
        # Production/release without JARVIS_CF_ACCESS_* → fail closed (misconfigured).
        if 'origin_access_gate' in globals() and not origin_access_gate(path=self.path,headers_get=self.headers,host_valid=self.valid(),client_address=self.client_address):
            _access_err=origin_access_deny_reason() if 'origin_access_deny_reason' in globals() else 'cloudflare_access_required'
            return self.respond(401,json.dumps({'error':_access_err}))
        # UX-19 / SEC-07: Grafana Alertmanager webhook — dedicated M2M auth before CSRF/admin.
        # Bypass Cloudflare Access interactive gate; never trust session cookies or admin Bearer.
        # Preserves inbox hooks: authorize → accept_grafana_webhook → write_inbox_batch → resolver_ingest.
        if self.path.split('?',1)[0] in ('/grafana-webhook','/grafana-alertmanager-webhook'):
            try:
                # SEC-06/F-02: Host gate — valid() loopback OR JARVIS_WEBHOOK_TRUSTED_HOSTS.
                host_ok=webhook_host_authorized(self.headers.get('Host'),host_valid=self.valid()) if 'webhook_host_authorized' in globals() else self.valid()
                if not host_ok:
                    return self.respond(403,json.dumps({'error':'webhook_host_forbidden'}))
                if self.headers.get('Transfer-Encoding') is not None:
                    return self.respond(400,json.dumps({'error':'transfer_encoding_forbidden'}))
                lengths=self.headers.get_all('Content-Length') or []
                if len(lengths)!=1 or not lengths[0].isdigit():
                    return self.respond(400,json.dumps({'error':'content_length_required'}))
                size=int(lengths[0])
                if not 0<=size<=1048576:
                    return self.respond(400,json.dumps({'error':'payload_size'}))
                idem=self.headers.get('Idempotency-Key') or self.headers.get('X-InfraOps-Idempotency')
                if 'admit_idempotency_key' in globals() and idem and not admit_idempotency_key(idem,path=self.path.split('?',1)[0],method='POST'):
                    return self.respond(409,json.dumps({'error':'replay','ok':False}))
                raw=self.rfile.read(size) if size else b'{}'
                auth_vals=self.headers.get_all('Authorization') or []
                authorized=False
                if 'authorize_grafana_webhook_request' in globals():
                    authorized=authorize_grafana_webhook_request(
                        authorization_values=auth_vals,
                        raw_body=raw,
                        timestamp_header=self.headers.get('X-InfraOps-Webhook-Timestamp'),
                        signature_header=self.headers.get('X-InfraOps-Webhook-Signature'),
                        cookie_header=self.headers.get('Cookie'),
                    )
                elif 'grafana_webhook_token_authorized' in globals():
                    authorized=grafana_webhook_token_authorized(auth_vals)
                if not authorized:
                    return self.respond(401,json.dumps({'error':'unauthorized'}))
                try:
                    body=json.loads(raw.decode('utf-8') or '{}')
                except Exception:
                    return self.respond(400,json.dumps({'error':'invalid_json'}))
                if not isinstance(body,dict):
                    return self.respond(400,json.dumps({'error':'invalid_payload'}))
                result=accept_grafana_webhook(body) if 'accept_grafana_webhook' in globals() else {'ok':False,'error':'webhook_hooks_unavailable','status':503}
                code=int(result.get('status') or (202 if result.get('ok') else 503))
                if code==204:
                    self.send_response(204);self.send_header('Cache-Control','no-store');
                    if 'apply_security_headers' in globals():
                        apply_security_headers(self.send_header, 'text/plain')
                    self.end_headers();return
                return self.respond(code,json.dumps(result,default=str))
            except ValueError:
                return self.respond(400,json.dumps({'ok':False,'error':'bad_request','invented_data':False}))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'error':'grafana_webhook_unavailable','invented_data':False}))
        if self.path=='/auth/login':
            # Access SSO primary: refuse password browser login (no downgrade / no public recovery).
            if 'access_sso_primary' in globals() and access_sso_primary():
                return self.respond(401,json.dumps({'error':'sso_required','identity_provider':'cloudflare_access'}))
            try:
                require_auth_ready()
            except AuthConfigError:
                return self.respond(503,json.dumps({'error':'auth_unavailable'}))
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
                # SEC-06: behind cloudflared, key lockout on Access identity — never X-Forwarded-For.
                if 'access_identity_for_rate_limit' in globals():
                    remote=access_identity_for_rate_limit(self.headers,fallback=remote)
                session=authenticate_password(
                    str(body.get('username') or ''),
                    str(body.get('password') or ''),
                    totp_code=(str(body.get('totp') or body.get('otp') or '') or None),
                    remote=remote,
                )
                next_path=safe_next_path(body.get('next'))
                secure=os.environ.get('JARVIS_COOKIE_SECURE','1')!='0'
                # BUG-FR-026 residual: reuse session TTL/username from authenticate — never re-load cfg.
                ttl=int(session.get('session_ttl_seconds') or 0)
                headers=[
                    ('Set-Cookie',session_cookie_header(session['session_id'],max_age=ttl,secure=secure)),
                    ('Set-Cookie',csrf_cookie_header(session['csrf'],max_age=ttl,secure=secure)),
                ]
                return self.respond(200,json.dumps({'ok':True,'username':session.get('username'),'role':session.get('role'),'csrf':session['csrf'],'next':next_path,'mfa':True,'identity_provider':'local','sso':False}),headers=headers)
            except AuthDenied as _auth_denied:
                msg=str(_auth_denied)
                if msg=='sso_required':
                    return self.respond(401,json.dumps({'error':'sso_required','identity_provider':'cloudflare_access'}))
                return self.respond(401,json.dumps({'error':'Invalid credentials.'}))
            except AuthConfigError:
                return self.respond(503,json.dumps({'error':'auth_unavailable'}))
            except Exception:
                return self.respond(400,json.dumps({'error':'bad_request'}))
        if self.path=='/auth/logout':
            cookie=self.headers.get('Cookie')
            sid=parse_cookie_header(cookie,COOKIE_NAME)
            if sid:
                # SEC-04-05: logout is state-changing — require CSRF/Origin (or M2M Bearer).
                if not self.application_admin_authorized():
                    return self.respond(403,json.dumps({'error':'csrf_required'}))
                revoke_session(sid)
            secure=os.environ.get('JARVIS_COOKIE_SECURE','1')!='0'
            payload={'ok':True}
            if 'access_logout_url' in globals():
                _alo=access_logout_url()
                if _alo: payload['access_logout_url']=_alo
            return self.respond(200,json.dumps(payload),headers=[
                ('Set-Cookie',clear_session_cookie_header(secure=secure)),
                ('Set-Cookie',clear_csrf_cookie_header(secure=secure)),
            ])
        if self.path=='/auth/password':
            # No public token-reset / forgot-password — authenticated change only (or NUC CLI).
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            if 'access_sso_primary' in globals() and access_sso_primary():
                return self.respond(403,json.dumps({'error':'sso_required','identity_provider':'cloudflare_access'}))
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
            except AuthDenied:
                return self.respond(401,json.dumps({'error':'Invalid credentials.'}))
            except Exception:
                return self.respond(400,json.dumps({'error':'bad_request'}))
        # Intentionally no public /auth/recovery forgot-password endpoint (Access SSO primary; NUC CLI only).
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
        if self.path.split('?',1)[0]=='/model-registry':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required','authority':'none'}))
            try:
                return self.respond(200,json.dumps(local_model_registry_snapshot(DB),default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'model_registry_unavailable','feature':'JI-12.1','authority':'none','production_go':False}))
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
        if self.path.split('?',1)[0].startswith('/operations-workspace'):
            if 'operations_workspace_http_dispatch' in globals() and operations_workspace_http_dispatch(self, DB):
                return
            return self.respond(503,json.dumps({'error':'operations_workspace_unavailable','authority':'none'}))
        if self.path.split('?',1)[0]=='/adaptive-recovery':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                stats=adaptive_learning_stats(DB) if 'adaptive_learning_stats' in globals() else {'authority':'none','memory_status':'unavailable'}
                metrics=adaptive_metrics_snapshot(DB) if 'adaptive_metrics_snapshot' in globals() else {}
                mode=adaptive_recovery_config() if 'adaptive_recovery_config' in globals() else {'mode':'DISABLED'}
                return self.respond(200,json.dumps({'overview':stats,'metrics':metrics,'rollout':mode,'section':'Čo sa JARVIS naučil','authority':'none','production_go':False},default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'adaptive_recovery_unavailable','authority':'none'}))
        if self.path.split('?',1)[0]=='/dependency-intelligence':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                view=dependency_map_view(DB) if 'dependency_map_view' in globals() else {'nodes':[],'edges':[],'authority':'none'}
                return self.respond(200,json.dumps(view,default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'dependency_intelligence_unavailable','authority':'none','nodes':[],'edges':[]}))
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
        if self.path.split('?',1)[0]=='/unified-infrastructure-context':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # JI-01: provenance/freshness context — Bernolákovo+Malachov; consume shared packs.
                rows=incidents_list() if 'incidents_list' in globals() else []
                packs=build_incident_evidence_packs(rows) if 'build_incident_evidence_packs' in globals() else None
                ctx=unified_infrastructure_context(database=DB,evidence_packs=packs,incidents=rows) if 'unified_infrastructure_context' in globals() else {'ok':False,'authority':'none','invented_data':False,'feature':'JI-01'}
                return self.respond(200,json.dumps(ctx,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'error':'unified_context_unavailable','authority':'none','invented_data':False,'feature':'JI-01'}))
        if self.path.split('?',1)[0]=='/daily-briefing':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # JI-14: structured daily briefing for homepage consumers (no PIC UI edits).
                rows=incidents_list() if 'incidents_list' in globals() else []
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
                wan=None
                try:
                    if 'wan_snapshot' in globals() and __import__('os').environ.get('INFRAOPS_WAN_HEALTH_ENABLED')=='1':
                        wan=wan_snapshot(DB)
                except Exception:
                    wan=None
                brief=homepage_daily_brief(incidents=rows,wan=wan,ready=ready,resolver=resolver,database=DB) if 'homepage_daily_brief' in globals() else {'ok':False,'authority':'none','invented_data':False,'feature':'JI-14'}
                return self.respond(200,json.dumps(brief,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'error':'daily_briefing_unavailable','authority':'none','invented_data':False,'feature':'JI-14'}))
        if self.path.split('?',1)[0]=='/wan-policy-brief':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # JI-06: existing wan_policy_brief — advisory only; no Multi-WAN V10 overwrite.
                wan=None
                multi=None
                try:
                    if 'wan_snapshot' in globals() and __import__('os').environ.get('INFRAOPS_WAN_HEALTH_ENABLED')=='1':
                        wan=wan_snapshot(DB)
                except Exception:
                    wan=None
                try:
                    if 'multiwan_snapshot' in globals() and __import__('os').environ.get('INFRAOPS_MULTIWAN_INTEL_ENABLED')=='1':
                        multi=multiwan_snapshot(DB)
                except Exception:
                    multi=None
                brief=wan_policy_brief(probes=wan,multiwan_snapshot=multi) if 'wan_policy_brief' in globals() else {'ok':False,'authority':'none','overwrites_multiwan_v10':False,'feature':'JI-06'}
                if isinstance(brief,dict):
                    brief.setdefault('feature','JI-06')
                    brief.setdefault('overwrites_multiwan_v10',False)
                return self.respond(200,json.dumps(brief,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'error':'wan_policy_brief_unavailable','authority':'none','overwrites_multiwan_v10':False,'feature':'JI-06'}))
        if self.path.split('?',1)[0]=='/hybrid-ai-optimization':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # JI-12: single hybrid budget authority; cloud-down → deterministic fallback.
                stop=False
                try:
                    if 'ready_snapshot' in globals():
                        stop=bool((ready_snapshot() or {}).get('unified_stop_active'))
                    elif 'resolver_settings' in globals():
                        stop=bool((resolver_settings() or {}).get('emergency_stop'))
                except Exception:
                    stop=False
                mode=None
                try:
                    if 'resolver_settings' in globals():
                        mode=(resolver_settings() or {}).get('ai_mode')
                except Exception:
                    mode=None
                report=hybrid_ai_optimization(database=DB,mode=mode,emergency_stop=stop) if 'hybrid_ai_optimization' in globals() else {'ok':False,'authority':'none','feature':'JI-12','fallback':'deterministic'}
                return self.respond(200,json.dumps(report,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'error':'hybrid_optimization_unavailable','authority':'none','fallback':'deterministic','feature':'JI-12'}))
        if self.path.split('?',1)[0]=='/cascade-protection':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # JI-15: cascade precheck — advisory only; Emergency Stop / fencing preserved.
                stop=False
                try:
                    if 'ready_snapshot' in globals():
                        stop=bool((ready_snapshot() or {}).get('unified_stop_active'))
                    elif 'resolver_settings' in globals():
                        stop=bool((resolver_settings() or {}).get('emergency_stop'))
                except Exception:
                    stop=False
                rows=incidents_list() if 'incidents_list' in globals() else []
                packs=build_incident_evidence_packs(rows) if 'build_incident_evidence_packs' in globals() else None
                grafana_ok=None
                try:
                    if 'grafana_integration_health' in globals():
                        gh=grafana_integration_health(database=DB)
                        grafana_ok=False if not isinstance(gh,dict) or gh.get('status') in ('unavailable','down','error') else True
                except Exception:
                    grafana_ok=False
                result=cascade_protection_precheck(emergency_stop=stop,unified_stop_active=stop,grafana_available=grafana_ok,evidence_packs=packs) if 'cascade_protection_precheck' in globals() else {'ok':False,'allowed':False,'authority':'none','feature':'JI-15'}
                return self.respond(200,json.dumps(result,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'allowed':False,'error':'cascade_protection_unavailable','authority':'none','feature':'JI-15'}))
'''

V238_INTELLIGENT_POST = '''
        if self.path.split('?',1)[0].startswith('/operations-workspace'):
            if 'operations_workspace_http_dispatch' in globals() and operations_workspace_http_dispatch(self, DB, body):
                return
            return self.respond(503,json.dumps({'error':'operations_workspace_unavailable','authority':'none'}))
        if self.path=='/adaptive-recovery/feedback':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                allowed={'incident','generation','verdict','reason','site','target','decision','fingerprint'}
                if not isinstance(body,dict) or set(body)-allowed or not {'incident','generation','verdict','site'}<=set(body):
                    return self.respond(400,json.dumps({'error':'invalid_feedback'}))
                operator=None
                if 'application_session_identity' in globals():
                    operator=application_session_identity(self)
                operator=operator or 'authenticated-administrator'
                result=adaptive_feedback_record(DB,body['incident'],body['generation'],body['verdict'],body.get('reason') or '',operator=operator,decision=body.get('decision'),target=body.get('target'),site=body.get('site'),fingerprint=body.get('fingerprint'))
                return self.respond(200,json.dumps(result,default=str))
            except ValueError:
                return self.respond(400,json.dumps({'error':'invalid_feedback','authority':'none'}))
            except Exception:
                return self.respond(503,json.dumps({'error':'adaptive_feedback_unavailable','authority':'none'}))
        if self.path=='/dependency-intelligence/what-if':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                graph=dependency_graph_load(DB) if 'dependency_graph_load' in globals() else {'nodes':[],'edges':[]}
                result=dependency_what_if(graph,body.get('question') if isinstance(body,dict) else None,body.get('targets') if isinstance(body,dict) else [],body.get('health') if isinstance(body,dict) else None)
                return self.respond(200,json.dumps(result,default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'what_if_unavailable','simulation_only':True,'physical_changes':False,'authority':'none'}))
        if self.path=='/dependency-intelligence/ask':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                graph=dependency_graph_load(DB) if 'dependency_graph_load' in globals() else {'nodes':[],'edges':[]}
                result=dependency_nl_answer(body.get('question') if isinstance(body,dict) else '',graph,body.get('health') if isinstance(body,dict) else None,provider_available=body.get('provider_available') is not False if isinstance(body,dict) else True)
                return self.respond(200,json.dumps(result,default=str))
            except Exception:
                return self.respond(503,json.dumps({'error':'dependency_answer_unavailable','invented':False,'authority':'none'}))
        if self.path=='/dependency-intelligence/candidate':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                result=dependency_candidate_decide(DB,body.get('candidate_id'),body.get('action'))
                return self.respond(200,json.dumps(result,default=str))
            except ValueError:
                return self.respond(400,json.dumps({'error':'invalid_candidate'}))
            except Exception:
                return self.respond(503,json.dumps({'error':'candidate_unavailable'}))
        if self.path=='/dependency-intelligence/correction':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                result=dependency_correct(DB,body.get('edge_id'),body.get('action'),body.get('payload'))
                return self.respond(200,json.dumps(result,default=str))
            except ValueError:
                return self.respond(400,json.dumps({'error':'invalid_correction'}))
            except Exception:
                return self.respond(503,json.dumps({'error':'correction_unavailable'}))
        if self.path=='/model-registry':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required','authority':'none'}))
            try:
                if not isinstance(body,dict):
                    return self.respond(400,json.dumps({'error':'body_required','feature':'JI-12.1','authority':'none'}))
                result=model_registry_request(DB,body,artifact_verifier=HttpProviderTransport())
                return self.respond(200,json.dumps(result,default=str))
            except ValueError as exc:
                return self.respond(400,json.dumps({'error':str(exc),'feature':'JI-12.1','authority':'none'}))
            except Exception:
                return self.respond(503,json.dumps({'error':'model_registry_unavailable','feature':'JI-12.1','authority':'none','production_go':False}))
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
        if self.path=='/cascade-protection':
            if not self.application_admin_authorized():
                return self.respond(403,json.dumps({'error':'Administrator authorization required'}))
            try:
                # JI-15 POST: enrolled blast-radius + stop/conflict gates (advisory only).
                if not isinstance(body,dict):
                    return self.respond(400,json.dumps({'error':'body_required','authority':'none','feature':'JI-15'}))
                stop=bool(body.get('emergency_stop'))
                try:
                    if not stop and 'ready_snapshot' in globals():
                        stop=bool((ready_snapshot() or {}).get('unified_stop_active'))
                except Exception:
                    pass
                rows=incidents_list() if 'incidents_list' in globals() else []
                packs=build_incident_evidence_packs(rows) if 'build_incident_evidence_packs' in globals() else body.get('evidence_packs')
                result=cascade_protection_precheck(
                    target=body.get('target'),
                    dependencies=body.get('dependencies') if isinstance(body.get('dependencies'),dict) else None,
                    critical=body.get('critical') if isinstance(body.get('critical'),list) else None,
                    management=body.get('management') if isinstance(body.get('management'),list) else None,
                    monitoring=body.get('monitoring') if isinstance(body.get('monitoring'),list) else None,
                    recovery=body.get('recovery') if isinstance(body.get('recovery'),list) else None,
                    operation_scope=str(body.get('operation_scope') or 'service'),
                    emergency_stop=stop,
                    unified_stop_active=stop,
                    dns_peer_uncertain=body.get('dns_peer_uncertain') is True,
                    conflicting_plans=body.get('conflicting_plans') if isinstance(body.get('conflicting_plans'),list) else None,
                    grafana_available=body.get('grafana_available'),
                    management_verified=body.get('management_verified') is True,
                    http_status_ok=body.get('http_status_ok') is True,
                    evidence_packs=packs if isinstance(packs,dict) else None,
                    plan_id=body.get('plan_id') if isinstance(body.get('plan_id'),str) else None,
                    expected_probes=body.get('expected_probes') if isinstance(body.get('expected_probes'),list) else None,
                    observed_probes=body.get('observed_probes') if isinstance(body.get('observed_probes'),dict) else None,
                    diagnostic_enrollment=body.get('diagnostic_enrollment') if isinstance(body.get('diagnostic_enrollment'),list) else None,
                    diagnostic_incident=body.get('diagnostic_incident') if isinstance(body.get('diagnostic_incident'),dict) else None,
                    diagnostic_evidence=body.get('diagnostic_evidence') if isinstance(body.get('diagnostic_evidence'),dict) else None,
                ) if 'cascade_protection_precheck' in globals() else {'ok':False,'allowed':False,'authority':'none','feature':'JI-15'}
                return self.respond(200,json.dumps(result,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'allowed':False,'error':'cascade_protection_unavailable','authority':'none','feature':'JI-15'}))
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
        "domain/contracts/provider_inference",
        "architecture/ai_providers",
        "infrastructure/transports/provider_http",
        "local_ai_benchmark",
        "continuous_learning",
        "model_registry",
        "adaptive_routing",
        "chat_extensions",
        "incident_retrieval",
        "device_classification",
        "nl_investigation",
        "hybrid_ai_engine",
        "intelligent_discovery",
        "infrastructure_assistant",
        # Codex P2: runtime hook + Monitoring forecasts need these in the flatten.
        # capacity_prediction (snapshot/collect) must precede capacity_predictions use-case
        # so package-free generated agents can serve real telemetry without importlib.
        "domain/contracts/jarvis_api",
        # JARVIS 3.0 P2-A: capability honesty stamps (features_extended ran-only).
        "domain/contracts/capability",
        "domain/contracts/catalog",
        # JARVIS 3.0 P2-C: infrastructure event projections + durable identity fields.
        "domain/contracts/events",
        "domain/contracts/recovery_lifecycle_events",
        # JARVIS 3.0 P2-H / P2-C: EventStorePort must survive flatten for generated runtime.
        "domain/contracts/event_store",
        # JARVIS 3.0 P2-G: EventBusPort (no concrete brokers in flatten).
        "domain/contracts/event_bus",
        # JARVIS 3.0 P2-B: advisory + centralized evaluate/enforce.
        "domain/policies/freeze",
        "domain/policies/advisory",
        "domain/policies/enforcement",
        "operating_modes",
        "application/use_cases/jarvis_ai_bridge",
        "application/use_cases/infrastructure_events",
        # JARVIS 3.0 P2-G: production EDA tick (flatten-safe; bus injected by bootstrap).
        "application/orchestration/event_bus_runtime",
        "application/use_cases/event_driven_recovery_sandbox",
        "capacity_prediction",
        "application/use_cases/capacity_predictions",
        "application/use_cases/digital_twin_brief",
        "application/use_cases/control_plane_brief",
        "application/use_cases/control_plane_healing",
        "application/use_cases/recovery_verification",
        "application/use_cases/wan_policy_brief",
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
        "application/use_cases/incident_explanations",
        "application/use_cases/daily_briefing",
        # JI-01/12/14/15 façades — consume ux19_ji_shared_v1; no parallel authorities.
        "application/use_cases/unified_infrastructure_context",
        "application/use_cases/hybrid_ai_optimization",
        "application/use_cases/cascade_protection",
        # JARVIS 3.1: adaptive recovery and dependency intelligence. Flatten-safe;
        # runtime.py resolves these globals at call time. Default mode DISABLED.
        "application/ports/recovery_memory",
        "application/ports/dependency_graph",
        "domain/contracts/observation_clock",
        "domain/recovery/identity",
        "domain/recovery/decisions",
        "application/services/recovery_settings",
        "application/ports/recovery_events",
        "infrastructure/persistence/recovery_memory",
        "infrastructure/monitoring/recovery_metrics",
        "domain/dependencies/model",
        "domain/dependencies/evaluation",
        "domain/dependencies/language",
        "infrastructure/persistence/dependency_graph",
        "infrastructure/adapters/dependency_observations",
        "application/use_cases/dependency_analysis",
        "application/use_cases/adaptive_recovery",
        "application/use_cases/recovery_lifecycle",
        # Generated runtime flattens package imports away. The existing SQLite
        # Event Bus and the contracts it needs must be globals before attach.
        "domain/contracts/bus_policy",
        "domain/contracts/bus_state_machine",
        "domain/contracts/protected_uow",
        "domain/contracts/delivery_fence",
        "domain/contracts/compensation_evidence",
        "domain/contracts/projection_effects",
        "domain/contracts/persistence_outcome",
        "infrastructure/persistence/event_store",
        "infrastructure/persistence/lease_renewal",
        "infrastructure/persistence/bus_test_faults",
        "infrastructure/persistence/sqlite_event_bus",
        "infrastructure/persistence/recovery_event_bus",
        "infrastructure/persistence/workspace_event_bus",
        "application/use_cases/recovery_runtime_hooks",
        "application/use_cases/dependency_conversation",
        "infrastructure/monitoring/recovery_observations",
        # Operations workspace: preferences, Jira knowledge, ranking, timeline, chat.
        "domain/workspace/preferences",
        "domain/workspace/untrusted_input",
        "domain/workspace/actions",
        "domain/incidents/similarity",
        "domain/incidents/prioritization",
        "domain/recovery/ranking",
        "application/ports/workspace_store",
        "infrastructure/persistence/workspace_store",
        "application/use_cases/workspace_events",
        "application/use_cases/user_preferences",
        "application/use_cases/jira_history",
        "application/use_cases/incident_similarity",
        "application/use_cases/recovery_evidence",
        "application/use_cases/resolution_ranking",
        "application/use_cases/impact_analysis",
        "application/use_cases/recurring_problems",
        "application/use_cases/incident_timeline",
        "application/use_cases/proactive_insights",
        "application/use_cases/action_catalog",
        "domain/incident_labels",
        "domain/contracts/incident_ops",
        "domain/incidents/correlation",
        "domain/incidents/rca",
        "domain/incidents/grafana_honesty",
        "domain/incidents/log_signatures",
        "domain/incidents/change_window",
        "domain/recovery/autonomy_modes",
        "application/ports/incidents",
        "incident_correlation",
        "rca_engine",
        "application/use_cases/incident_correlation_facade",
        "application/use_cases/incident_cluster_lifecycle",
        "application/use_cases/incident_evidence_collection",
        "application/use_cases/incident_intelligence",
        "application/use_cases/incident_runbook_approval",
        "application/use_cases/incident_postmortem_publication",
        "application/use_cases/incident_investigation",
        "application/use_cases/operations_workspace",
        "application/use_cases/workspace_chat",
        "application/use_cases/resolution_execution",
        "application/use_cases/jira_updates",
        "presentation/api/operations_workspace",
        "domain/integrations/catalog",
        "domain/integrations/health",
        "domain/integrations/ssh_identity",
        "domain/credentials/profiles",
        "application/ports/integration_management",
        "infrastructure/secrets/nordpass_provider",
        "infrastructure/secrets/secret_providers",
        "domain/credentials/credential_bindings",
        "domain/credentials/credential_health",
        "infrastructure/persistence/integration_management_store",
        "application/use_cases/credential_manager",
        "application/use_cases/credential_resolver",
        "application/use_cases/nordpass_credentials",
        "application/use_cases/connection_diagnostics",
        "application/use_cases/integration_management",
        "application/use_cases/credential_rotation",
        "application/use_cases/integration_onboarding",
        "application/use_cases/jira_integration_config",
        "application/use_cases/credential_recommendations",
        "presentation/api/integration_management",
        "application/ports/cache",
        "application/services/cache_policy",
        "infrastructure/cache/memory",
        "infrastructure/cache/redis_cache",
        "infrastructure/monitoring/cache_metrics",
        "application/use_cases/cache_invalidation",
        "application/use_cases/workspace_projections",
        "application/use_cases/workspace_event_hub",
        "application/use_cases/cache_runtime",
    ):
        parts.append(_load(name))
    # event_store reads DR_EVENT_TYPES. Flattening disaster_recovery.py would
    # redefine Authority, _SHA256, and _require_nonempty with different bodies.
    # Read the contract from disk. Generation jobs do not put the repo root on
    # sys.path, so this module cannot import resolver.
    dr_source = (ROOT / "resolver" / "domain" / "contracts" / "disaster_recovery.py").read_text(encoding="utf-8")
    dr_types = None
    for node in ast.parse(dr_source).body:
        if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "DR_EVENT_TYPES" for target in node.targets):
            dr_types = ast.literal_eval(node.value)
            break
    if not isinstance(dr_types, tuple) or not dr_types:
        raise RuntimeError("dr_event_types_missing")
    parts.append("DR_EVENT_TYPES = " + repr(dr_types))
    parts.append(
        "def migrate_v238_intelligent_infrastructure(database):\n"
        "    hybrid=ensure_hybrid_ai_schema(database)\n"
        "    discovery=ensure_discovery_schema(database)\n"
        "    registry={'feature':'JI-12.1','available':False}\n"
        "    if 'model_registry_schema' in globals():\n"
        "        registry_db=__import__('sqlite3').connect(database)\n"
        "        model_registry_schema(registry_db)\n"
        "        registry_db.commit()\n"
        "        registry_db.close()\n"
        "        registry['available']=True\n"
        "    return {'hybrid_ai':hybrid,'discovery':discovery,'model_registry':registry,'version':'2.38','authority':'none'}\n"
    )
    return "\n".join(parts)


def patch_agent(source: str) -> str:
    # Embed Access (SEC-06) + RBAC + SSO IdP + auth + HTTP ASVS helpers (order matters for flatten).
    # access_sso depends on cloudflare_access + rbac; admin_browser_auth depends on rbac + access_sso.
    access_block = _load("cloudflare_access")
    rbac_block = _load("rbac")
    sso_block = _load("access_sso")
    auth_block = _load("admin_browser_auth")
    http_sec_block = _load("http_security")
    infra_block = _intelligent_infrastructure_modules()
    if "def application_admin_authorized(" in source and "COOKIE_NAME" not in source:
        start = source.index("class Handler(")
        source = (
            source[:start]
            + "\n"
            + access_block
            + "\n"
            + rbac_block
            + "\n"
            + sso_block
            + "\n"
            + auth_block
            + "\n"
            + http_sec_block
            + "\n"
            + infra_block
            + "\n"
            + source[start:]
        )
    elif "def ensure_hybrid_ai_schema(" not in source and "class Handler(" in source:
        start = source.index("class Handler(")
        source = source[:start] + "\n" + infra_block + "\n" + source[start:]
    elif "COOKIE_NAME" in source and "class Handler(" in source:
        start = source.index("class Handler(")
        # Idempotent re-entry: inject Access, RBAC, and/or HTTP security if missing.
        prefix = ""
        if "def cloudflare_access_authorized(" not in source:
            prefix += access_block + "\n"
        if "def permission_for_http(" not in source:
            prefix += rbac_block + "\n"
        if "def access_sso_primary(" not in source:
            prefix += sso_block + "\n"
        if "def security_response_headers(" not in source:
            prefix += http_sec_block + "\n"
        if prefix:
            source = source[:start] + "\n" + prefix + source[start:]

    # Replace Bearer-only gate with Access + session/Bearer + server-side RBAC path checks.
    old_gate = """    def application_admin_authorized(self):
        import hmac
        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')
        supplied=self.headers.get_all('Authorization') or []
        return self.valid() and len(admin)>=32 and len(supplied)==1 and hmac.compare_digest(supplied[0].encode(),('Bearer '+admin).encode())"""
    new_gate = """    def application_admin_authorized(self):
        # SEC-06/F-02: Access JWT when configured; production/release fails closed if unset.
        if 'cloudflare_access_authorized' in globals() and not cloudflare_access_authorized(self.headers):
            return False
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
            path=self.path.split('?',1)[0],
            access_headers=self.headers,
        )"""
    if old_gate in source:
        source = once(source, old_gate, new_gate)
    else:
        # Idempotent / alternate formatting.
        source = once_if_present(
            source,
            "def application_admin_authorized(self):\n        import hmac\n        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')",
            "def application_admin_authorized(self):\n        if 'cloudflare_access_authorized' in globals() and not cloudflare_access_authorized(self.headers):\n            return False\n        return application_admin_authorized(\n            host_valid=self.valid(),\n            authorization_values=self.headers.get_all('Authorization') or [],\n            cookie_header=self.headers.get('Cookie'),\n            csrf_header=self.headers.get(CSRF_HEADER),\n            method=self.command,\n            origin_header=self.headers.get('Origin'),\n            host_header=self.headers.get('Host'),\n            sec_fetch_site=self.headers.get('Sec-Fetch-Site'),\n            trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],\n            path=self.path.split('?',1)[0],\n            access_headers=self.headers,\n        )\n        import hmac\n        admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')",
        )
        # Upgrade prior session-only gate to include path + Access headers for SSO IdP.
        source = once_if_present(
            source,
            "sec_fetch_site=self.headers.get('Sec-Fetch-Site'),\n            trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],\n            path=self.path.split('?',1)[0],\n        )",
            "sec_fetch_site=self.headers.get('Sec-Fetch-Site'),\n            trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],\n            path=self.path.split('?',1)[0],\n            access_headers=self.headers,\n        )",
        )
        source = once_if_present(
            source,
            "sec_fetch_site=self.headers.get('Sec-Fetch-Site'),\n            trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],\n        )",
            "sec_fetch_site=self.headers.get('Sec-Fetch-Site'),\n            trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],\n            path=self.path.split('?',1)[0],\n            access_headers=self.headers,\n        )",
        )

    # Extend respond() for Set-Cookie + ASVS security headers (SEC-04).
    # Staged V2.37 inherits source/app.py: respond(self,status,data,ctype=...).
    _respond_sec = (
        "def respond(self,status,data,ctype='application/json',headers=None):\n"
        "        self.send_response(status);self.send_header('Content-Type',ctype);"
        "self.send_header('Cache-Control','no-store');\n"
        "        if 'apply_security_headers' in globals():\n"
        "            apply_security_headers(self.send_header, ctype)\n"
        "        else:\n"
        "            self.send_header('X-Content-Type-Options','nosniff');\n"
        "            self.send_header('X-Frame-Options','DENY');\n"
        "        for item in (headers or []):\n"
        "            self.send_header(item[0], item[1])\n"
        "        self.end_headers();self.wfile.write(data.encode())"
    )
    if "apply_security_headers(self.send_header, ctype)" not in source:
        if "def respond(self,status,data,ctype='application/json',headers=None):" in source:
            # Prior v238 cookie-only respond — upgrade to ASVS headers.
            source = once_if_present(
                source,
                "def respond(self,status,data,ctype='application/json',headers=None):\n"
                "        self.send_response(status);self.send_header('Content-Type',ctype);"
                "self.send_header('Cache-Control','no-store');"
                "self.send_header('X-Content-Type-Options','nosniff');\n"
                "        for item in (headers or []):\n"
                "            self.send_header(item[0], item[1])\n"
                "        self.end_headers();self.wfile.write(data.encode())",
                _respond_sec,
            )
        else:
            source = once_if_present(
                source,
                "def respond(self,status,data,ctype='application/json'):\n"
                "        self.send_response(status);self.send_header('Content-Type',ctype);"
                "self.send_header('Cache-Control','no-store');"
                "self.send_header('X-Content-Type-Options','nosniff');"
                "self.end_headers();self.wfile.write(data.encode())",
                _respond_sec,
            )
            source = once_if_present(
                source,
                "def respond(self, status, data, ctype='application/json'):\n"
                "        self.send_response(status); self.send_header('Content-Type', ctype); "
                "self.send_header('Cache-Control', 'no-store'); "
                "self.send_header('X-Content-Type-Options', 'nosniff'); "
                "self.end_headers(); self.wfile.write(data.encode())",
                "def respond(self, status, data, ctype='application/json', headers=None):\n"
                "        self.send_response(status); self.send_header('Content-Type', ctype); "
                "self.send_header('Cache-Control', 'no-store');\n"
                "        if 'apply_security_headers' in globals():\n"
                "            apply_security_headers(self.send_header, ctype)\n"
                "        else:\n"
                "            self.send_header('X-Content-Type-Options', 'nosniff');\n"
                "            self.send_header('X-Frame-Options', 'DENY');\n"
                "        for item in (headers or []):\n"
                "            self.send_header(item[0], item[1])\n"
                "        self.end_headers(); self.wfile.write(data.encode())",
            )
        # Legacy / alternate compact helpers seen in some fixtures.
        source = once_if_present(
            source,
            "def respond(self, code, body='{}', content='application/json; charset=utf-8'):\n"
            "        body=body.encode(); self.send_response(code); "
            "self.send_header('Content-Type', content); "
            "self.send_header('Content-Length', str(len(body))); "
            "self.end_headers(); self.wfile.write(body)",
            "def respond(self, code, body='{}', content='application/json; charset=utf-8', headers=None):\n"
            "        body=body.encode(); self.send_response(code); "
            "self.send_header('Content-Type', content); "
            "self.send_header('Content-Length', str(len(body)));\n"
            "        if 'apply_security_headers' in globals():\n"
            "            apply_security_headers(self.send_header, content)\n"
            "        for item in (headers or []):\n"
            "            self.send_header(item[0], item[1])\n"
            "        self.end_headers(); self.wfile.write(body)",
        )
        source = once_if_present(
            source,
            "def respond(self,code,body='{}',content='application/json; charset=utf-8'):\n"
            "        body=body.encode();self.send_response(code);"
            "self.send_header('Content-Type',content);"
            "self.send_header('Content-Length',str(len(body)));"
            "self.end_headers();self.wfile.write(body)",
            "def respond(self,code,body='{}',content='application/json; charset=utf-8',headers=None):\n"
            "        body=body.encode();self.send_response(code);"
            "self.send_header('Content-Type',content);"
            "self.send_header('Content-Length',str(len(body)));\n"
            "        if 'apply_security_headers' in globals():\n"
            "            apply_security_headers(self.send_header, content)\n"
            "        for item in (headers or []):\n"
            "            self.send_header(item[0],item[1])\n"
            "        self.end_headers();self.wfile.write(body)",
        )

    # Public shell assets: CSP + frame denial (SEC-04).
    source = once_if_present(
        source,
        "def respond_public_shell(self,data,ctype):\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type',ctype)\n"
        "        self.send_header('Cache-Control','public, max-age=300')\n"
        "        self.send_header('X-Content-Type-Options','nosniff')\n"
        "        self.end_headers()\n"
        "        self.wfile.write(data.encode())",
        "def respond_public_shell(self,data,ctype):\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type',ctype)\n"
        "        self.send_header('Cache-Control','public, max-age=300')\n"
        "        if 'apply_security_headers' in globals():\n"
        "            apply_security_headers(self.send_header, ctype)\n"
        "        else:\n"
        "            self.send_header('X-Content-Type-Options','nosniff')\n"
        "            self.send_header('X-Frame-Options','DENY')\n"
        "        self.end_headers()\n"
        "        self.wfile.write(data.encode())",
    )

    # SEC-16 F-02: Access JWT gate at the start of do_GET (covers /ready + public shell when env set).
    # F-01 still requires probe-only /ready when Access is unset (handled in v237 READY_ROUTE).
    if "origin_access_gate(path=self.path" not in source:
        source = once_if_present(
            source,
            "    def do_GET(self):",
            "    def do_GET(self):" + ORIGIN_ACCESS_GET,
        )
        if "origin_access_gate(path=self.path" not in source:
            source = once_if_present(
                source,
                "    def do_GET(self):\n        if self.path.split('?',1)[0]=='/ready':",
                "    def do_GET(self):" + ORIGIN_ACCESS_GET + "        if self.path.split('?',1)[0]=='/ready':",
            )

    # Public auth session GET + login page + SEC-05 GET rate limit.
    source = once_if_present(
        source,
        "public=self.path in ('/health','/health/inventory','/offline.html','/manifest.webmanifest','/sw.js','/ui-icon.svg') or self.path.split('?',1)[0]=='/'",
        "try:\n"
        "            _rl_path=self.path.split('?',1)[0]\n"
        "            _rl_remote=self.client_address[0] if self.client_address else None\n"
        "            _rl_bucket=api_rate_bucket_for_path(_rl_path, self.command) if 'api_rate_bucket_for_path' in globals() else 'public'\n"
        "            if 'api_rate_limit_admit' in globals() and not api_rate_limit_admit(_rl_remote, _rl_bucket):\n"
        "                return self.respond(429,json.dumps({'error':'rate_limited'}))\n"
        "        except Exception:\n"
        "            return self.respond(429,json.dumps({'error':'rate_limited'}))\n"
        "        if self.path.split('?',1)[0]=='/auth/session':\n"
        "            # SEC-02/06: Access SSO primary — bootstrap CSRF session from verified JWT.\n"
        "            if 'access_sso_primary' in globals() and access_sso_primary():\n"
        "                remote=self.client_address[0] if self.client_address else None\n"
        "                if 'access_identity_for_rate_limit' in globals():\n"
        "                    remote=access_identity_for_rate_limit(self.headers,fallback=remote)\n"
        "                sso=access_sso_session_payload(self.headers) if 'access_sso_session_payload' in globals() else {'authenticated':False,'error':'sso_unavailable'}\n"
        "                if not sso.get('authenticated'):\n"
        "                    code=401\n"
        "                    if sso.get('error')=='cloudflare_access_misconfigured': code=401\n"
        "                    return self.respond(code,json.dumps(sso))\n"
        "                session=bootstrap_access_sso_session(self.headers,remote=remote) if 'bootstrap_access_sso_session' in globals() else None\n"
        "                if not session:\n"
        "                    return self.respond(401,json.dumps({'authenticated':False,'error':'access_identity_not_enrolled','sso':True,'identity_provider':'cloudflare_access'}))\n"
        "                secure=os.environ.get('JARVIS_COOKIE_SECURE','1')!='0'\n"
        "                ttl=int(session.get('session_ttl_seconds') or 0)\n"
        "                body={'authenticated':True,'username':session.get('username'),'role':session.get('role'),'csrf':session['csrf'],'identity_provider':'cloudflare_access','sso':True,'email':sso.get('email'),'mfa':bool(sso.get('mfa')),'mfa_status':sso.get('mfa_status') or 'unknown','mfa_evidenced':bool(sso.get('mfa_evidenced')),'mfa_policy_required':bool(sso.get('mfa_policy_required')),'auth_verified':bool(sso.get('auth_verified',True)),'token_kind':sso.get('token_kind') or 'user','display_name':sso.get('display_name')}\n"
        "                if sso.get('access_logout_url'): body['access_logout_url']=sso.get('access_logout_url')\n"
        "                return self.respond(200,json.dumps(body),headers=[('Set-Cookie',session_cookie_header(session['session_id'],max_age=ttl,secure=secure)),('Set-Cookie',csrf_cookie_header(session['csrf'],max_age=ttl,secure=secure))])\n"
        "            try:\n"
        "                require_auth_ready()\n"
        "            except AuthConfigError:\n"
        "                return self.respond(503,json.dumps({'error':'auth_unavailable','authenticated':False}))\n"
        "            cookie=self.headers.get('Cookie')\n"
        "            row=validate_session(parse_cookie_header(cookie,COOKIE_NAME),csrf=None,require_csrf=False)\n"
        "            if not row:\n"
        "                return self.respond(401,json.dumps({'authenticated':False}))\n"
        "            return self.respond(200,json.dumps({'authenticated':True,'username':row['username'],'role':row.get('role'),'csrf':row['csrf'],'identity_provider':'local','sso':False}))\n"
        "        public=self.path in ('/health','/health/inventory','/offline.html','/manifest.webmanifest','/sw.js','/ui-icon.svg','/auth/session') or self.path.split('?',1)[0]=='/' or self.path.split('?',1)[0].startswith('/assets/')",
    )
    # Idempotent: if older session injection still returns str(exc), sanitize it.
    source = once_if_present(
        source,
        "return self.respond(503,json.dumps({'error':str(exc),'authenticated':False}))",
        "return self.respond(503,json.dumps({'error':'auth_unavailable','authenticated':False}))",
    )

    # Insert auth POSTs before the admin gate on do_POST (unique first gate).
    source = once(
        source,
        "if not self.application_admin_authorized():\n            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')",
        AUTH_ROUTE_POST
        + "        if not self.application_admin_authorized():\n            return self.respond(403,'{\"error\":\"Administrator authorization required\"}')",
    )

    # F1/F2/F11 + UX-19 API routes (admin-authorized).
    # Gate on the *handler* form — UI JS already contains the string "/hybrid-ai",
    # which previously skipped injection and left /incident-center 404 on generated runtime.
    if "if self.path.split('?',1)[0]=='/hybrid-ai':" not in source:
        source = once_if_present(
            source,
            "if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))",
            V238_INTELLIGENT_GET
            + "        if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))",
        )
        # do_POST handlers sit inside try: (12-space indent); GET uses 8-space class body.
        post_routes = "\n".join(
            (("    " + line) if line.strip() else line) for line in V238_INTELLIGENT_POST.splitlines()
        )
        if not post_routes.endswith("\n"):
            post_routes += "\n"
        source = once_if_present(
            source,
            "if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))",
            post_routes
            + "            if self.path=='/budget': return self.respond(200,json.dumps(save_budget(body)))",
        )
        # Expand POST allow-list when present.
        source = once_if_present(
            source,
            "'/knowledge','/resolver'",
            "'/knowledge','/resolver','/intelligent-discovery','/infrastructure-assistant','/cascade-protection'",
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
        dist_index = ROOT / "ui" / "dist" / "index.html"
        html_source = dist_index if dist_index.is_file() else (ROOT / "ui" / "index.html")
        assets = {}
        assets_dir = ROOT / "ui" / "dist" / "assets"
        if assets_dir.is_dir():
            for asset in sorted(assets_dir.rglob("*")):
                if asset.is_file():
                    assets["/assets/" + asset.relative_to(assets_dir).as_posix()] = asset.read_text(encoding="utf-8")
        pwa = (
            "HTML = "
            + repr(html_source.read_text(encoding="utf-8"))
            + "\n"
            "FRONTEND_ASSETS = "
            + repr(assets)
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
            "PREMIUM_UX_OVERHAUL = "
            + repr((ROOT / "ui" / "modules" / "ux-overhaul.js").read_text(encoding="utf-8"))
            + "\n"
            "PREMIUM_UX_REACT_CATALOG = "
            + repr((ROOT / "ui" / "src" / "features" / "infrastructure" / "deviceCatalog.ts").read_text(encoding="utf-8"))
            + "\n"
        )
        lines[n.lineno - 1 : n.end_lineno] = [pwa]
        source = "".join(lines)

    source = once_if_present(
        source,
        '"version":"2.37"',
        '"version":"2.38"',
    )
    source = once_if_present(
        source,
        "with LOCK: answer=chat(msg,sid)",
        "with LOCK: answer=(workspace_chat_answer(msg,sid) if 'workspace_chat_answer' in globals() else (dependency_chat_answer(msg,sid) if 'dependency_chat_answer' in globals() else chat(msg,sid)))",
    )
    source = once_if_present(
        source,
        "if self.path.split('?',1)[0]=='/': return self.respond(200,HTML,'text/html; charset=utf-8')",
        "if self.path.split('?',1)[0].startswith('/assets/') and 'FRONTEND_ASSETS' in globals():\n"
        "            _asset=FRONTEND_ASSETS.get(self.path.split('?',1)[0])\n"
        "            if _asset is None: return self.respond(404,'{\"error\":\"not_found\"}')\n"
        "            _ctype='text/css; charset=utf-8' if self.path.split('?',1)[0].endswith('.css') else 'application/javascript; charset=utf-8'\n"
        "            return self.respond(200,_asset,_ctype)\n"
        "        if self.path.split('?',1)[0]=='/': return self.respond(200,HTML,'text/html; charset=utf-8')",
    )
    source = once_if_present(source, "'version': '2.37'", "'version': '2.38'")
    # F-01 dual /ready (probe + full) embeds two spaced version literals — bump all.
    if source.count('"version": "2.37"') >= 1:
        source = source.replace('"version": "2.37"', '"version": "2.38"')
    if source.count('"installed_version": "2.37"') >= 1:
        source = source.replace(
            '"installed_version": "2.37"', '"installed_version": "2.38"'
        )

    # Hermetic DNS for isolated E2E (AUD-RC-01): prefer real UDP to
    # INFRAOPS_HERMETIC_DNS_ENDPOINT=host:port (IsolatedDnsResponder). Optional
    # INFRAOPS_HERMETIC_DNS_STATE JSON is a last-resort unit stub only — E2E must
    # use the endpoint. Production unset → live dns_probe unchanged.
    source = once_if_present(
        source,
        "def dns_probe(args):\n    server=args['server']; host,ip=DNS_SERVERS[server]; name=args['domain'].rstrip('.').encode('idna').decode('ascii'); mode=args['transport']",
        "def dns_probe(args):\n"
        "    endpoint=(os.environ.get('INFRAOPS_HERMETIC_DNS_ENDPOINT') or '').strip()\n"
        "    if endpoint and ':' in endpoint:\n"
        "        host,port_s=endpoint.rsplit(':',1)\n"
        "        try: port=int(port_s)\n"
        "        except ValueError: return {'server':args.get('server'),'transport':args.get('transport') or 'udp','error':'TimeoutError'}\n"
        "        name=args['domain'].rstrip('.').encode('idna').decode('ascii'); mode=args.get('transport') or 'udp'\n"
        "        if len(name)>253 or not all(re.fullmatch(r'[A-Za-z0-9_-]{1,63}',x) for x in name.split('.')): raise ValueError('Invalid DNS name')\n"
        "        qtype={'A':1,'AAAA':28}[args['type']]; ident=secrets.randbelow(65536)\n"
        "        packet=struct.pack('!6H',ident,256,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\\0'+struct.pack('!HH',qtype,1)\n"
        "        start=time.monotonic()\n"
        "        try:\n"
        "            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:\n"
        "                s.settimeout(2); s.connect((host,port)); s.send(packet); data=s.recv(65535)\n"
        "            # Minimal A-answer parse (same shape as production success).\n"
        "            answers=[]; off=12\n"
        "            qd=struct.unpack('!H',data[4:6])[0]; an=struct.unpack('!H',data[6:8])[0]\n"
        "            for _ in range(qd):\n"
        "                while data[off]: off+=1+data[off]\n"
        "                off+=5\n"
        "            for _ in range(an):\n"
        "                if data[off]&0xC0==0xC0: off+=2\n"
        "                else:\n"
        "                    while data[off]: off+=1+data[off]\n"
        "                    off+=1\n"
        "                typ,clas,ttl,rdlen=struct.unpack('!HHIH',data[off:off+10]); off+=10\n"
        "                rdata=data[off:off+rdlen]; off+=rdlen\n"
        "                if typ==1 and rdlen==4: answers.append('.'.join(str(b) for b in rdata))\n"
        "            return {'server':args.get('server'),'transport':mode,'domain':args['domain'],'rcode':data[3]&0xF,'truncated':bool(data[2]&0x2),'answers':answers,'answer_count':len(answers),'elapsed_ms':int((time.monotonic()-start)*1000)}\n"
        "        except Exception as e:\n"
        "            return {'server':args.get('server'),'transport':mode,'error':type(e).__name__}\n"
        "    hermetic=os.environ.get('INFRAOPS_HERMETIC_DNS_STATE')\n"
        "    if hermetic:\n"
        "        import json as _json_hermetic_dns\n"
        "        try:\n"
        "            payload=_json_hermetic_dns.loads(open(hermetic,'r',encoding='utf-8').read())\n"
        "        except Exception:\n"
        "            return {'server':args.get('server'),'transport':args.get('transport') or 'udp','error':'TimeoutError'}\n"
        "        out={'server':args.get('server'),'transport':args.get('transport') or 'udp'}\n"
        "        if isinstance(payload,dict):\n"
        "            for k,v in payload.items():\n"
        "                if k!='server': out[k]=v\n"
        "        return out\n"
        "    server=args['server']; host,ip=DNS_SERVERS[server]; name=args['domain'].rstrip('.').encode('idna').decode('ascii'); mode=args['transport']",
    )
    # AUD-R3-01 operator B+C: Paramiko transport; remove OpenSSH from agent payload.
    source = _embed_ssh_transport(source)
    source = _patch_agent_openssh_to_transport(source)
    compile(source, "app.py", "exec")
    return source


def _embed_ssh_transport(source: str) -> str:
    """Embed typed Paramiko SSH transport once (AUD-R3-01 operator B+C).

    Stub/minimal agents used by unit tests may omit SSH anchors — skip embed
    rather than fail closed on patch_agent for unrelated auth/SSO suites.
    Full V2.37+ agent/executor sources always include an injection anchor.
    """
    if "class ParamikoSSHTransport" in source and "def run_ssh_alias(" in source:
        return source
    block = _load("ssh_transport")
    # Prefer enrolled_ssh (executor). Agent uses diagnostic helpers — inject before first SSH site.
    for anchor in (
        "def enrolled_ssh(config, command):",
        "def ssh_diagnostic(operation):",
    ):
        if anchor in source:
            return once(source, anchor, block + "\n\n" + anchor)
    # No SSH surface in this source (test stub) — leave unchanged.
    return source


def _patch_agent_openssh_to_transport(source: str) -> str:
    """Replace agent /usr/bin/ssh diagnostics with Paramiko transport (no OpenSSH).

    Stub agents without SSH diagnostic helpers are left unchanged (unit-test fixtures).
    """
    if "def ssh_diagnostic(operation):" not in source:
        return source
    helper = (
        "def _infraops_agent_ssh(host, command, *, timeout, host_key_algorithms=None):\n"
        "    target = direct_target(host=host, username='infraops',\n"
        "        identity_file=Path('/run/infraops-ssh/id_ed25519'),\n"
        "        known_hosts_file=Path('/run/infraops-ssh/known_hosts'),\n"
        "        host_key_algorithms=host_key_algorithms)\n"
        "    result = run_ssh(target, command, timeout=timeout)\n"
        "    if result.timed_out:\n"
        "        raise ValueError('SSH command timed out')\n"
        "    return completed_process_view(result)\n"
    )
    if "def _infraops_agent_ssh(" not in source:
        source = once(
            source,
            "def ssh_diagnostic(operation):",
            helper + "\ndef ssh_diagnostic(operation):",
        )
    source = once_if_present(
        source,
        "def ssh_diagnostic(operation):\n"
        "    r=subprocess.run(['/usr/bin/ssh','-T','-i','/run/infraops-ssh/id_ed25519',"
        "'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',"
        "'-o','UserKnownHostsFile=/run/infraops-ssh/known_hosts','-o','HostKeyAlgorithms=ssh-ed25519',"
        "'-o','ConnectTimeout=5','infraops@172.19.0.1',operation],capture_output=True,text=True,timeout=15)\n"
        "    return {'exit_code':r.returncode,'stdout':r.stdout[:3500],'stderr':r.stderr[:1000]}\n",
        "def ssh_diagnostic(operation):\n"
        "    r=_infraops_agent_ssh('172.19.0.1',operation,timeout=15,host_key_algorithms=('ssh-ed25519',))\n"
        "    return {'exit_code':r.returncode,'stdout':r.stdout[:3500],'stderr':r.stderr[:1000]}\n",
    )
    source = once_if_present(
        source,
        "def mt_diagnostic(name):\n"
        "    r=subprocess.run(['/usr/bin/ssh','-T','-i','/run/infraops-ssh/id_ed25519',"
        "'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',"
        "'-o','UserKnownHostsFile=/run/infraops-ssh/known_hosts','-o','ConnectTimeout=5',"
        "'infraops@192.168.7.1',MT_OPS[name]],capture_output=True,text=True,timeout=20)\n"
        "    return {'exit_code':r.returncode,'stdout':r.stdout[-3500:] if name in ('mt_logs','mt_wan_status') "
        "else r.stdout[:3500],'stderr':r.stderr[:700],'truncated':len(r.stdout)>3500 or len(r.stderr)>700}\n",
        "def mt_diagnostic(name):\n"
        "    r=_infraops_agent_ssh('192.168.7.1',MT_OPS[name],timeout=20)\n"
        "    return {'exit_code':r.returncode,'stdout':r.stdout[-3500:] if name in ('mt_logs','mt_wan_status') "
        "else r.stdout[:3500],'stderr':r.stderr[:700],'truncated':len(r.stdout)>3500 or len(r.stderr)>700}\n",
    )
    source = once_if_present(
        source,
        "def switch_ssh(device,command):\n"
        "    if device not in DEVICES: raise ValueError('Unknown device')\n"
        "    return subprocess.run(['/usr/bin/ssh','-T','-i','/run/infraops-ssh/id_ed25519',"
        "'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',"
        "'-o','UserKnownHostsFile=/run/infraops-ssh/known_hosts','-o','ConnectTimeout=5',"
        "'infraops@'+DEVICES[device],command],capture_output=True,text=True,timeout=30)\n",
        "def switch_ssh(device,command):\n"
        "    if device not in DEVICES: raise ValueError('Unknown device')\n"
        "    return _infraops_agent_ssh(DEVICES[device],command,timeout=30)\n",
    )
    source = once_if_present(
        source,
        "def read_device(device,command):\n"
        "    if device not in ALL_DEVICES: raise ValueError('Unknown device')\n"
        "    return subprocess.run(['/usr/bin/ssh','-T','-i','/run/infraops-ssh/id_ed25519',"
        "'-o','IdentitiesOnly=yes','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',"
        "'-o','UserKnownHostsFile=/run/infraops-ssh/known_hosts','-o','ConnectTimeout=5',"
        "'infraops@'+ALL_DEVICES[device],command],capture_output=True,text=True,timeout=45)\n",
        "def read_device(device,command):\n"
        "    if device not in ALL_DEVICES: raise ValueError('Unknown device')\n"
        "    return _infraops_agent_ssh(ALL_DEVICES[device],command,timeout=45)\n",
    )
    # Transport module may mention /usr/bin/ssh in the forbid list — ban argv uses only.
    if "['/usr/bin/ssh'" in source or '["/usr/bin/ssh"' in source:
        raise ValueError("agent still invokes /usr/bin/ssh after B+C patch")
    return source


def _patch_executor_openssh_to_transport(source: str) -> str:
    """Replace executor OpenSSH primitives with Paramiko transport (isolated recovery)."""
    enrolled_old = (
        "def enrolled_ssh(config, command):\n"
        "    alias = config.get('ssh_alias', '')\n"
        "    if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):\n"
        "        raise ValueError('Invalid enrolled SSH alias')\n"
        "    try:\n"
        "        ssh_bin = os.environ.get('INFRAOPS_SSH_BIN') or '/usr/bin/ssh'\n"
        "        if not isinstance(ssh_bin, str) or not ssh_bin.startswith('/') or len(ssh_bin) > 4096:\n"
        "            raise ValueError('Invalid INFRAOPS_SSH_BIN')\n"
        "        result = subprocess.run(\n"
        "            [ssh_bin, '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',\n"
        "             '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',\n"
        "             'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command],\n"
        "            capture_output=True, text=True, timeout=12,\n"
        "        )\n"
        "    except subprocess.TimeoutExpired:\n"
        "        raise ValueError('SSH command timed out') from None\n"
        "    if result.returncode == 255:\n"
        "        raise ValueError('SSH connection or host authentication failed')\n"
        "    return result.returncode, result.stdout[:2000].strip()\n"
    )
    enrolled_new = (
        "def enrolled_ssh(config, command):\n"
        "    alias = config.get('ssh_alias', '')\n"
        "    if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):\n"
        "        raise ValueError('Invalid enrolled SSH alias')\n"
        "    # AUD-R3-01 B+C: Paramiko (or hermetic INFRAOPS_SSH_BIN stub). Never /usr/bin/ssh.\n"
        "    result = run_ssh_alias(BASE / 'ssh-v222.conf', alias, command, timeout=12)\n"
        "    if result.timed_out:\n"
        "        raise ValueError('SSH command timed out')\n"
        "    code = 255 if result.exit_code is None else int(result.exit_code)\n"
        "    if code == 255:\n"
        "        raise ValueError('SSH connection or host authentication failed')\n"
        "    return code, result.stdout_text[:2000].strip()\n"
    )
    source = once(source, enrolled_old, enrolled_new)

    # Replace only the OpenSSH subprocess block inside routeros_cli_run.
    ros_old = (
        "        try:\n"
        "            result = subprocess.run(\n"
        "                ['/usr/bin/ssh', '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',\n"
        "                 '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',\n"
        "                 'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command],\n"
        "                stdin=subprocess.DEVNULL, stdout=files['stdout'], stderr=files['stderr'], timeout=60,\n"
        "            )\n"
        "            code, timed_out = result.returncode, False\n"
        "        except subprocess.TimeoutExpired:\n"
        "            code, timed_out = None, True\n"
    )
    ros_new = (
        "        try:\n"
        "            result = run_ssh_alias(BASE / 'ssh-v222.conf', alias, command, timeout=60)\n"
        "            files['stdout'].write(result.stdout)\n"
        "            files['stderr'].write(result.stderr)\n"
        "            if result.timed_out:\n"
        "                code, timed_out = None, True\n"
        "            else:\n"
        "                code, timed_out = result.exit_code, False\n"
        "        except ValueError:\n"
        "            code, timed_out = None, True\n"
    )
    source = once(source, ros_old, ros_new)

    managed_old = (
        "def managed_ssh_run(config, command):\n"
        "    ssh_command_value(command)\n"
        "    alias = config.get('ssh_alias', '')\n"
        "    if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):\n"
        "        raise ValueError('Invalid enrolled SSH alias')\n"
        "    return managed_command_run(\n"
        "        ['/usr/bin/ssh', '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',\n"
        "             '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',\n"
        "             'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command], 'ssh-output')\n"
    )
    managed_new = (
        "def managed_ssh_run(config, command):\n"
        "    ssh_command_value(command)\n"
        "    alias = config.get('ssh_alias', '')\n"
        "    if not isinstance(alias, str) or not DEVICE_ID.fullmatch(alias):\n"
        "        raise ValueError('Invalid enrolled SSH alias')\n"
        "    folder = BASE / 'ssh-output'\n"
        "    folder.mkdir(mode=0o700, exist_ok=True)\n"
        "    hc3_private_path(folder, directory=True)\n"
        "    token = secrets.token_hex(16)\n"
        "    paths = {name: folder / (token + '.' + name) for name in ('stdout', 'stderr')}\n"
        "    sizes = {name: 0 for name in paths}\n"
        "    for name, path in paths.items():\n"
        "        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)\n"
        "        with os.fdopen(fd, 'wb') as fh:\n"
        "            pass\n"
        "    result = run_ssh_alias(BASE / 'ssh-v222.conf', alias, command, timeout=60,\n"
        "                          output_limit=SSH_OUTPUT_LIMIT)\n"
        "    for name in paths:\n"
        "        data = result.stdout if name == 'stdout' else result.stderr\n"
        "        paths[name].write_bytes(data[:SSH_OUTPUT_LIMIT])\n"
        "        sizes[name] = len(data)\n"
        "    code = None if result.timed_out else result.exit_code\n"
        "    return {'exit_code': code, 'timed_out': result.timed_out, 'capture_error': False,\n"
        "            'verified': False,\n"
        "            'output': {name: {'path': str(path), 'bytes': path.stat().st_size,\n"
        "                              'truncated': sizes[name] > SSH_OUTPUT_LIMIT}\n"
        "                       for name, path in paths.items()}}\n"
    )
    source = once(source, managed_old, managed_new)

    # maintenance_long_ssh may already be Paramiko via flattened enrolled_maintenance.py.
    maint_old = (
        'def maintenance_long_ssh(config,kind,resource,command=None):\n'
        '    import subprocess\n'
        '    alias=config.get("ssh_alias")\n'
        '    if kind!="certificate" or not isinstance(alias,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",alias):\n'
        '        raise ValueError("Invalid renewal SSH binding")\n'
        '    result=subprocess.run(["/usr/bin/ssh","-F",str(Path(BASE)/"ssh-v222.conf"),"-o","BatchMode=yes",'
        '"-o","StrictHostKeyChecking=yes","-o","ConnectTimeout=5","-o","ClearAllForwardings=yes",'
        '"-o","RequestTTY=no","--",alias,command if command is not None else "sudo -n "+MAINTENANCE_COMMANDS["certificate"]+" apply "+resource],'
        'capture_output=True,text=True,timeout=210)\n'
        '    return result.returncode,result.stdout[:2000].strip()\n'
    )
    maint_new = (
        'def maintenance_long_ssh(config,kind,resource,command=None):\n'
        '    alias=config.get("ssh_alias")\n'
        '    if kind!="certificate" or not isinstance(alias,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",alias):\n'
        '        raise ValueError("Invalid renewal SSH binding")\n'
        '    cmd=command if command is not None else "sudo -n "+MAINTENANCE_COMMANDS["certificate"]+" apply "+resource\n'
        '    result=run_ssh_alias(Path(BASE)/"ssh-v222.conf",alias,cmd,timeout=210)\n'
        '    if result.timed_out:\n'
        '        raise ValueError("SSH command timed out")\n'
        '    code=255 if result.exit_code is None else int(result.exit_code)\n'
        '    return code,result.stdout_text[:2000].strip()\n'
    )
    source = once_if_present(source, maint_old, maint_new)
    if "def maintenance_long_ssh(" in source and "run_ssh_alias(" not in source[source.index("def maintenance_long_ssh("):source.index("def maintenance_long_ssh(")+800]:
        raise ValueError("maintenance_long_ssh missing run_ssh_alias after B+C patch")
    if "['/usr/bin/ssh'" in source or '["/usr/bin/ssh"' in source:
        raise ValueError("executor still invokes /usr/bin/ssh after B+C patch")
    # enrolled_ssh must not default the OpenSSH binary anymore.
    if "or '/usr/bin/ssh'" in source or 'or "/usr/bin/ssh"' in source:
        raise ValueError("executor still defaults INFRAOPS_SSH_BIN to OpenSSH")
    return source


def patch_executor(source: str) -> str:
    source = once_if_present(source, '"version":"2.37"', '"version":"2.38"')
    source = _embed_ssh_transport(source)
    source = _patch_executor_openssh_to_transport(source)
    compile(source, "executor.py", "exec")
    return source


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
