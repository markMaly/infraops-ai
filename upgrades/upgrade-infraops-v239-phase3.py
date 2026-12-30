"""JARVIS 3.0 Phase 3 — Digital Twin REST route wiring (read-only).

Applies onto flattened/package runtimes. Physical writes stay disabled.
"""
from __future__ import annotations

import ast
import pathlib


def once(source: str, needle: str, insertion: str) -> str:
    if insertion.strip() in source:
        return source
    if needle not in source:
        raise SystemExit(f"needle missing for Phase 3 twin upgrade: {needle[:80]!r}")
    return source.replace(needle, insertion + needle, 1)


def apply(path: str | pathlib.Path) -> None:
    target = pathlib.Path(path)
    source = target.read_text(encoding="utf-8")

    # Import twin dispatch (package-mode preferred; globals fallback for flatten).
    import_block = (
        "try:\n"
        "    from resolver.presentation.api.digital_twin import digital_twin_http_dispatch\n"
        "    from resolver.bootstrap.twin_wiring import build_digital_twin_platform\n"
        "except Exception:\n"
        "    digital_twin_http_dispatch=globals().get('digital_twin_http_dispatch')\n"
        "    build_digital_twin_platform=globals().get('build_digital_twin_platform')\n"
    )
    if "build_digital_twin_platform" not in source:
        # Insert at module scope after the docstring and any future imports.
        tree = ast.parse(source, filename=str(target))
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
        lines.insert(offset, import_block)
        source = "".join(lines)

    route_block = '''
        # JARVIS 3.0 Phase 3 — Digital Twin REST API (advisory, physical_writes=false)
        _twin_path=self.path.split('?',1)[0]
        if _twin_path.startswith('/api/digital-twin') or _twin_path.startswith('/digital-twin'):
            import hmac as _route_hmac, json as _route_json, os as _route_os
            admin=_route_os.environ.get('INFRAOPS_INTEGRATION_ADMIN_TOKEN','')
            authorized=bool(self.valid() and len(admin)>=32 and _route_hmac.compare_digest(self.headers.get('Authorization','').encode(),('Bearer '+admin).encode()))
            if not authorized and hasattr(self,'application_admin_authorized'):
                try: authorized=bool(self.application_admin_authorized())
                except Exception: authorized=False
            try:
                body=None
                if self.command=='POST':
                    length=int(self.headers.get('Content-Length') or 0)
                    raw=self.rfile.read(max(0,min(length,1_000_000))) if length else b'{}'
                    body=_route_json.loads(raw.decode() or '{}')
                factory=(lambda: build_digital_twin_platform(database=DB)) if 'build_digital_twin_platform' in globals() and callable(build_digital_twin_platform) else None
                status,payload=digital_twin_http_dispatch(_twin_path,method=self.command,body=body,platform_factory=factory,authorized=authorized) if callable(globals().get('digital_twin_http_dispatch') or digital_twin_http_dispatch) else (503,{'ok':False,'error':'twin_dispatch_unavailable','authority':'none','physical_writes':False})
                return self.respond(status,_route_json.dumps(payload,default=str))
            except Exception:
                return self.respond(503,_route_json.dumps({'ok':False,'error':'twin_unavailable','authority':'none','physical_writes':False}))
'''

    # Insert before /topology handler when present; else before /budget.
    if "if self.path=='/topology':" in source:
        source = once(source, "        if self.path=='/topology':", route_block)
    elif "if self.path=='/budget':" in source:
        source = once(source, "        if self.path=='/budget':", route_block)
    elif route_block.strip() not in source:
        # Append into do_GET-like block as best-effort.
        raise SystemExit("no suitable insertion point for Phase 3 twin routes")

    # Never overwrite the runtime with an invalid route insertion.
    compile(source, str(target), "exec", dont_inherit=True)
    target.write_text(source, encoding="utf-8")


if __name__ == "__main__":
    import sys

    if len(sys.argv) != 2:
        raise SystemExit("usage: upgrade-infraops-v239-phase3.py <runtime.py>")
    apply(sys.argv[1])
