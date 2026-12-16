"""JARVIS 3.0 Phase 10 — Premium UX REST route wiring (read-only honesty).

Applies onto flattened/package runtimes. Never grants production_go or
Final Acceptance. Physical writes stay disabled.
"""
from __future__ import annotations

import pathlib


def once(source: str, needle: str, insertion: str) -> str:
    if insertion.strip() in source:
        return source
    if needle not in source:
        raise SystemExit(f"needle missing for Phase 10 premium UX upgrade: {needle[:80]!r}")
    return source.replace(needle, insertion + needle, 1)


def apply(path: str | pathlib.Path) -> None:
    target = pathlib.Path(path)
    source = target.read_text(encoding="utf-8")

    import_block = (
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
    if "premium_ux_http_dispatch" not in source:
        marker = "import os\n"
        if marker in source:
            source = once(source, marker, marker + import_block)
        else:
            source = import_block + source

    route_block = '''
        # JARVIS 3.0 Phase 10 — Premium UX honesty / acceptance (production_go=false)
        _pux_path=self.path.split('?',1)[0]
        if _pux_path.startswith('/api/premium-ux') or _pux_path.startswith('/premium-ux'):
            import hmac
            admin=os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')
            authorized=bool(self.valid() and len(admin)>=32 and hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()))
            if not authorized and hasattr(self,'application_admin_authorized'):
                try: authorized=bool(self.application_admin_authorized())
                except Exception: authorized=False
            try:
                body=None
                if self.command=='POST':
                    length=int(self.headers.get('Content-Length') or 0)
                    raw=self.rfile.read(max(0,min(length,1_000_000))) if length else b'{}'
                    body=json.loads(raw.decode() or '{}')
                factory=premium_ux_default_pack_factory() if 'premium_ux_default_pack_factory' in globals() and callable(premium_ux_default_pack_factory) else None
                ops_factory=premium_ux_default_operations_factory() if 'premium_ux_default_operations_factory' in globals() and callable(premium_ux_default_operations_factory) else None
                # Operations compose is sensitive — dispatch itself 403s when authorized=False.
                status,payload=premium_ux_http_dispatch(_pux_path,method=self.command,body=body,pack_factory=factory,operations_factory=ops_factory,authorized=authorized) if callable(globals().get('premium_ux_http_dispatch') or premium_ux_http_dispatch) else (503,{'ok':False,'error':'premium_ux_dispatch_unavailable','error_id':'premium_ux_dispatch_unavailable','authority':'none','physical_writes':False,'production_go':False,'final_acceptance':False})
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

    if "if self.path=='/topology':" in source:
        source = once(source, "        if self.path=='/topology':", route_block + "        if self.path=='/topology':")
    elif "if self.path=='/budget':" in source:
        source = once(source, "        if self.path=='/budget':", route_block + "        if self.path=='/budget':")
    elif route_block.strip() not in source:
        raise SystemExit("no suitable insertion point for Phase 10 premium UX routes")

    target.write_text(source, encoding="utf-8")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        raise SystemExit("usage: upgrade-infraops-v239-phase10.py <runtime.py>")
    apply(sys.argv[1])
