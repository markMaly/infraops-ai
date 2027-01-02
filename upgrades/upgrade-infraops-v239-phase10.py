"""JARVIS 3.0 Phase 10 — Premium UX REST route wiring (read-only honesty).

Applies onto flattened/package runtimes. Embeds premium UX modules when the
generated agent has no resolver package. Aligns /wan-health and
/recovery-readiness with cookie session OR Bearer (fail-closed).

Never grants production_go or Final Acceptance. Physical writes stay disabled.
"""
from __future__ import annotations

import ast
import importlib.util
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]

_PREMIUM_UX_FLATTEN = (
    "domain/contracts/premium_ux",
    "application/use_cases/premium_ux_acceptance",
    "application/use_cases/premium_ux_operations",
    "presentation/api/premium_ux",
)

_SESSION_OR_BEARER = (
    "            if hasattr(self,'application_admin_authorized'):\n"
    "                if not self.application_admin_authorized():\n"
    "                    return self.respond(403,json.dumps({'error':'administrator_authorization_required','error_id':'administrator_authorization_required','authority':'none'}))\n"
    "            else:\n"
    "                import hmac\n"
    "                admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
    "                if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()):\n"
    "                    return self.respond(403,json.dumps({'error':'administrator_authorization_required','error_id':'administrator_authorization_required','authority':'none'}))\n"
)

_RECOVERY_BEARER = (
    "        if self.path=='/recovery-readiness':\n"
    "            import hmac\n"
    "            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
    "            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n"
    "            return self.respond(200,json.dumps(recovery_snapshot(DB) if os.environ.get('INFRAOPS_RECOVERY_ENABLED')=='1' else []))"
)
_RECOVERY_SESSION = (
    "        if self.path=='/recovery-readiness':\n"
    + _SESSION_OR_BEARER
    + "            return self.respond(200,json.dumps(recovery_snapshot(DB) if os.environ.get('INFRAOPS_RECOVERY_ENABLED')=='1' else []))"
)

_WAN_BEARER = (
    "        if self.path=='/wan-health':\n"
    "            import hmac\n"
    "            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
    "            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n"
    "            return self.respond(200,json.dumps(wan_snapshot(DB) if os.environ.get('INFRAOPS_WAN_HEALTH_ENABLED')=='1' else []))"
)
_WAN_SESSION = (
    "        if self.path=='/wan-health':\n"
    + _SESSION_OR_BEARER
    + "            return self.respond(200,json.dumps(wan_snapshot(DB) if os.environ.get('INFRAOPS_WAN_HEALTH_ENABLED')=='1' else []))"
)
_TOPOLOGY_BEARER = (
    "        if self.path=='/topology':\n"
    "            import hmac\n"
    "            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
    "            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n"
    "            return self.respond(200,json.dumps(digital_twin_snapshot(DB)))"
)
_TOPOLOGY_SESSION = (
    "        if self.path=='/topology':\n"
    + _SESSION_OR_BEARER
    + "            return self.respond(200,json.dumps(digital_twin_snapshot(DB)))"
)
_OPERATOR_CONFIG_BEARER = (
    "        if self.path=='/operator-config':\n"
    "            import hmac\n"
    "            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')\n"
    "            if not self.valid() or len(admin)<32 or not hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()): return self.respond(403,'{}')\n"
    "            try: return self.respond(200,json.dumps(operator_config_request(DB)))\n"
    "            except Exception: return self.respond(503,'{}')"
)
_OPERATOR_CONFIG_SESSION = (
    "        if self.path=='/operator-config':\n"
    + _SESSION_OR_BEARER
    + "            try: return self.respond(200,json.dumps(operator_config_request(DB)))\n"
    "            except Exception: return self.respond(503,'{}')"
)


def once(source: str, needle: str, insertion: str) -> str:
    if insertion.strip() in source:
        return source
    if needle not in source:
        raise SystemExit(f"needle missing for Phase 10 premium UX upgrade: {needle[:80]!r}")
    return source.replace(needle, insertion + needle, 1)


def _flatten_module(block: str) -> str:
    upgrade_path = ROOT / "upgrades" / "upgrade-infraops-v238.py"
    spec = importlib.util.spec_from_file_location("upgrade_v238_phase10_flatten", upgrade_path)
    if spec is None or spec.loader is None:
        raise SystemExit("phase10_flatten_v238_unavailable")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.flatten_module(block)


def _embed_premium_ux_modules(source: str) -> str:
    if "def premium_ux_http_dispatch(" in source:
        return source
    if "class Handler" not in source:
        return source
    parts: list[str] = []
    for rel in _PREMIUM_UX_FLATTEN:
        path = ROOT / "resolver" / f"{rel}.py"
        if not path.is_file():
            raise SystemExit(f"phase10_module_missing:{rel}")
        parts.append(_flatten_module(path.read_text(encoding="utf-8")))
    start = source.index("class Handler")
    return source[:start] + "\n" + "\n".join(parts) + "\n" + source[start:]


def _align_cookie_session_reads(source: str) -> str:
    if _RECOVERY_BEARER in source:
        source = source.replace(_RECOVERY_BEARER, _RECOVERY_SESSION, 1)
    if _WAN_BEARER in source:
        source = source.replace(_WAN_BEARER, _WAN_SESSION, 1)
    if _TOPOLOGY_BEARER in source:
        source = source.replace(_TOPOLOGY_BEARER, _TOPOLOGY_SESSION, 1)
    if _OPERATOR_CONFIG_BEARER in source:
        source = source.replace(_OPERATOR_CONFIG_BEARER, _OPERATOR_CONFIG_SESSION, 1)
    return source


def patch_source(source: str, *, package: bool = False) -> str:
    # Tiny hotfix fixtures have no Handler routes — leave them unchanged.
    if not package and "class Handler" not in source:
        return source
    source = _embed_premium_ux_modules(source)
    source = _align_cookie_session_reads(source)
    handler = "class Handler(BaseHTTPRequestHandler):\n"
    if handler in source and "    def version_string(self):" not in source:
        source = source.replace(handler, handler + "    def version_string(self):\n        return 'JARVIS'\n", 1)

    # Disclose only the calendar day of ledger initialization to the browser.
    budget = "if self.path=='/budget': return self.respond(200,json.dumps(cost_overview()))"
    source = source.replace(budget, """if self.path=='/budget':
            from datetime import datetime as _budget_date, timezone as _budget_zone
            overview = dict(cost_overview())
            started = overview.pop('started', None)
            if type(started) in (int, float):
                overview['started_day_utc'] = _budget_date.fromtimestamp(started, _budget_zone.utc).date().isoformat()
            return self.respond(200,json.dumps(overview))""", 1)
    # The analytics generation clock is not incident evidence. Retain all
    # incident timestamps and freshness values used by operators.
    center = "snap=incident_center_snapshot(rows,database=DB)"
    anchor = "                return self.respond(200,json.dumps(snap,default=str))"
    if center in source and "analytics.pop('observed_at', None)" not in source:
        offset = source.index(center)
        source = source[:offset] + source[offset:].replace(anchor, """                analytics = snap.get('analytics')
                if isinstance(analytics, dict):
                    analytics.pop('observed_at', None)
                # The dashboard uses elapsed ages. Absolute worker times stay
                # on the dedicated health route. Leave incident evidence intact.
                health = snap.get('grafana_health')
                if isinstance(health, dict):
                    health = snap['grafana_health'] = dict(health)
                    health.pop('last_sync', None)
                    if isinstance(health.get('backlog'), dict):
                        health['backlog'] = dict(health['backlog'])
                        health['backlog'].pop('last_successful_processing_at', None)
""" + anchor, 1)

    # Flattened generated agents already define dispatch at module level.
    # Importing the same name collides with the def; mutable fallbacks collide too.
    flattened = "def premium_ux_http_dispatch(" in source
    import_block = (
        "import json\n"
        "try:\n"
        "    from resolver.presentation.api.premium_ux import (\n"
        "        premium_ux_http_dispatch,\n"
        "        default_pack_factory as premium_ux_default_pack_factory,\n"
        "        default_operations_factory as premium_ux_default_operations_factory,\n"
        "    )\n"
        "except Exception:\n"
        "    premium_ux_http_dispatch=globals().get('premium_ux_http_dispatch')\n"
        "    premium_ux_default_pack_factory=globals().get('premium_ux_default_pack_factory')\n"
        "    premium_ux_default_operations_factory=globals().get('premium_ux_default_operations_factory')\n"
    )
    if (not flattened) and "premium_ux_default_pack_factory" not in source:
        # Insert at module scope after the docstring and any future imports.
        tree = ast.parse(source)
        offset = 0
        for index, node in enumerate(tree.body):
            if (index == 0 and ast.get_docstring(tree) is not None) or (
                isinstance(node, ast.ImportFrom) and node.module == "__future__"
            ):
                continue
            offset = node.lineno - 1
            if getattr(node, "decorator_list", None):
                offset = node.decorator_list[0].lineno - 1
            break
        lines = source.splitlines(keepends=True)
        if not any(isinstance(n, ast.Import) and any(
            x.name == "os" and x.asname is None for x in n.names
        ) for n in tree.body):
            import_block = "import os\n" + import_block
        lines.insert(offset, import_block)
        source = "".join(lines)

    route_block = '''
        # JARVIS 3.0 Phase 10 — Premium UX honesty / acceptance (production_go=false)
        _pux_path=self.path.split('?',1)[0]
        if _pux_path.startswith('/api/premium-ux') or _pux_path.startswith('/premium-ux'):
            import hmac
            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')
            authorized=bool(self.valid() and len(admin)>=32 and hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()))
            _pux_ops=_pux_path.startswith('/api/premium-ux/operations') or _pux_path.startswith('/premium-ux/operations')
            if not authorized and hasattr(self,'application_admin_authorized'):
                try: session_ok=bool(self.application_admin_authorized())
                except Exception: session_ok=False
                if session_ok and not _pux_ops:
                    authorized=True
                elif session_ok and _pux_ops:
                    try:
                        ident=resolve_request_identity(host_valid=self.valid(),authorization_values=self.headers.get_all('Authorization') or [],cookie_header=self.headers.get('Cookie'),csrf_header=self.headers.get('X-Jarvis-CSRF'),method=self.command,origin_header=self.headers.get('Origin'),host_header=self.headers.get('Host'),sec_fetch_site=self.headers.get('Sec-Fetch-Site'),trusted_hosts=[h.strip() for h in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if h.strip()],access_headers=self.headers) if 'resolve_request_identity' in globals() else None
                    except Exception:
                        ident=None
                    authorized=bool(ident is not None and getattr(ident,'role',None)=='admin')
            try:
                body=None
                if self.command=='POST':
                    length=int(self.headers.get('Content-Length') or 0)
                    raw=self.rfile.read(max(0,min(length,1_000_000))) if length else b'{}'
                    body=json.loads(raw.decode() or '{}')
                _pack_factory=globals().get('premium_ux_default_pack_factory') or globals().get('default_pack_factory')
                _ops_factory=globals().get('premium_ux_default_operations_factory') or globals().get('default_operations_factory')
                factory=_pack_factory() if callable(_pack_factory) else None
                ops_factory=_ops_factory(database=globals().get('DB')) if callable(_ops_factory) else None
                _dispatch=globals().get('premium_ux_http_dispatch')
                # Operations compose is sensitive — dispatch itself 403s when authorized=False.
                status,payload=_dispatch(_pux_path,method=self.command,body=body,pack_factory=factory,operations_factory=ops_factory,authorized=authorized) if callable(_dispatch) else (503,{'ok':False,'error':'premium_ux_dispatch_unavailable','error_id':'premium_ux_dispatch_unavailable','authority':'none','physical_writes':False,'production_go':False,'final_acceptance':False})
                if isinstance(payload,dict):
                    payload['production_go']=False
                    payload['final_acceptance']=False
                    # Belt-and-braces: never leak operations screens on unauthorized.
                    if (not authorized) and ('screens' in payload or 'screen' in payload):
                        payload.pop('screens',None); payload.pop('screen',None)
                        payload['ok']=False; payload['error']='administrator_authorization_required'; payload['error_id']='administrator_authorization_required'
                        status=403
                return self.respond(status,json.dumps(payload,default=str))
            except Exception:
                return self.respond(503,json.dumps({'ok':False,'error':'premium_ux_unavailable','error_id':'premium_ux_unavailable','authority':'none','physical_writes':False,'production_go':False,'final_acceptance':False}))
'''

    # Prefer insertion AFTER the Cloudflare Access gate so unauthenticated
    # /api/premium-ux/* cannot 200 before Access. Stub fixtures without
    # Access still insert at do_GET / do_POST.
    get_marker = "JARVIS 3.0 Phase 10 — Premium UX honesty"
    post_marker = "JARVIS 3.0 Phase 10 — Premium UX POST dispatch"
    if get_marker not in source:
        access_anchor = (
            "            return self.respond(401,json.dumps("
            "{'error':_access_err,'hint':'Cf-Access-Jwt-Assertion'}))\n"
        )
        if access_anchor in source:
            source = source.replace(access_anchor, access_anchor + route_block, 1)
        else:
            marker = "    def do_GET(self):\n"
            if marker in source:
                source = source.replace(marker, marker + route_block, 1)
            elif "def do_GET(self):" in source and "INFRAOPS_INTEGRATION_ADMIN_TOKEN" in source:
                raise SystemExit("no suitable insertion point for Phase 10 premium UX routes")

    # Wire the same dispatch into do_POST so GO/ACCEPTED mutations return
    # final_acceptance_refused from premium_ux_http_dispatch rather than a
    # generic POST allowlist 403.
    if post_marker not in source and get_marker in source:
        post_block = route_block.replace(get_marker, post_marker, 1)
        post_access_anchor = (
            "            return self.respond(401,json.dumps({'error':_access_err}))\n"
            "        # UX-19 / SEC-07: Grafana Alertmanager webhook"
        )
        post_access_with_block = (
            "            return self.respond(401,json.dumps({'error':_access_err}))\n"
            + post_block
            + "        # UX-19 / SEC-07: Grafana Alertmanager webhook"
        )
        if post_access_anchor in source:
            source = source.replace(post_access_anchor, post_access_with_block, 1)
        else:
            post_marker_line = "    def do_POST(self):\n"
            if post_marker_line in source:
                source = source.replace(post_marker_line, post_marker_line + post_block, 1)

    return source


def apply(path: str | pathlib.Path) -> None:
    target = pathlib.Path(path)
    source = patch_source(target.read_text(encoding="utf-8"), package=True)
    if "JARVIS 3.0 Phase 10 — Premium UX honesty" not in source:
        raise SyntaxError("missing Premium UX GET handler")
    compile(source, str(target), "exec", dont_inherit=True)
    target.write_text(source, encoding="utf-8")


def apply_to_agent_bytes(agent: str | bytes) -> str:
    text = agent.decode("utf-8") if isinstance(agent, (bytes, bytearray)) else str(agent)
    return patch_source(text)


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        raise SystemExit("usage: upgrade-infraops-v239-phase10.py <runtime.py>")
    apply(sys.argv[1])
