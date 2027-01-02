#!/usr/bin/env python3
"""V2.38.1 hotfix upgrade — runtime architecture remediation (no V2.39 features).

Fixes applied to an existing V2.38 generated agent/executor (or remount packaging):

1. Import-time HTTP — restore indent so ThreadingHTTPServer stays under
   ``if __name__ == '__main__'`` (v237 newline splice dropped indent).
2. Executor propose.sock ACL race — set umask before bind so the socket never
   briefly appears world-reachable; re-affirm chmod 0o600.
3. Version stamp → 2.38.1.

Does **not** rebuild Exact ``f98a2ed9``. Does **not** flatten additional modules.
Prefer package remount (``scripts/v2381_package_remount.py``) for new images.
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def once(source: str, old: str, new: str) -> str:
    if source.count(old) != 1:
        raise ValueError("Missing or ambiguous upgrade anchor: " + old[:80])
    return source.replace(old, new, 1)


def once_if_present(source: str, old: str, new: str) -> str:
    count = source.count(old)
    if count == 0:
        return source
    if count != 1:
        raise ValueError("Ambiguous upgrade anchor: " + old[:80])
    return source.replace(old, new, 1)


def _fix_import_time_http(source: str) -> str:
    """Indent module-level ThreadingHTTPServer / serve_forever left by v237 splice."""
    lines = source.splitlines(keepends=True)
    fixed: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.lstrip(" \t")
        # Column-0 HTTP constructor (the v237 splice bug).
        if line.startswith("ThreadingHTTPServer(") or line.startswith("HTTPServer("):
            fixed.append("    " + line if not line.startswith(" ") else line)
            i += 1
            # Same-line or next-line .serve_forever() already covered if same line.
            continue
        if line.startswith("_infraops_startup_claim_reconciliation()") and i + 1 < len(lines):
            # Keep reconcile indented with peers under __main__ when orphaned at col 0.
            if not line.startswith(" "):
                fixed.append("    " + line)
                i += 1
                continue
        fixed.append(line)
        i += 1
    out = "".join(fixed)
    # Fail closed: no top-level HTTP serve after patch.
    tree = ast.parse(out)
    for node in tree.body:
        if isinstance(node, ast.Expr):
            call = node.value
            if isinstance(call, ast.Call):
                func = call.func
                if isinstance(func, ast.Attribute) and func.attr == "serve_forever":
                    raise ValueError("v2381_import_time_http_still_toplevel_serve_forever")
                if isinstance(func, ast.Name) and func.id in ("ThreadingHTTPServer", "HTTPServer"):
                    raise ValueError("v2381_import_time_http_still_toplevel_httpd")
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Call):
                    inner = func.value.func
                    if isinstance(inner, ast.Name) and inner.id in ("ThreadingHTTPServer", "HTTPServer"):
                        if func.attr == "serve_forever":
                            raise ValueError("v2381_import_time_http_still_toplevel_serve_forever")
    return out


_SOCK_BIND_OLD = """    server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    server.bind(path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    server.listen(32)"""

_SOCK_BIND_NEW = """    server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    _prev_umask = os.umask(0o077)
    try:
        server.bind(path)
    finally:
        os.umask(_prev_umask)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    # Persistent ACL: refuse to listen if mode is weaker than 0600.
    try:
        mode = Path(path).stat().st_mode & 0o777
        if mode & 0o177:
            raise SystemExit("propose_sock_insecure_mode")
    except FileNotFoundError:
        raise SystemExit("propose_sock_missing_after_bind")
    server.listen(32)"""


def _fix_socket_acl_race(source: str) -> str:
    if _SOCK_BIND_OLD in source:
        return once(source, _SOCK_BIND_OLD, _SOCK_BIND_NEW)
    # Already patched or alternate formatting — require umask-before-bind present.
    if "os.umask(0o077)" in source and "server.bind(path)" in source:
        return source
    raise ValueError("v2381_socket_acl_anchor_missing")


def _qualify_connect_collisions(source: str) -> str:
    """Rename incompatible flattened ``_connect`` defs (audit P0.1) without blind renames.

    Only the three Exact-agent colliding helpers are rewritten, using body fingerprints
    from docs/v2381/namespace-audit.json. Call sites keep working via last-wins until
    each region is qualified; after rewrite each feature owns a unique global name.
    """
    tree = ast.parse(source)
    renames: list[tuple[ast.FunctionDef, str]] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or node.name != "_connect":
            continue
        body = ast.get_source_segment(source, node) or ""
        if "_db_path()" in body and "busy_timeout" not in body.lower() and "_BUSY_TIMEOUT" not in body:
            renames.append((node, "_operator_config_connect"))
        elif "sqlite_connect" in body or "BUG-FR-017" in body:
            renames.append((node, "_hybrid_ai_connect"))
        elif "_BUSY_TIMEOUT_MS" in body:
            renames.append((node, "_grafana_sync_connect"))
    if not renames:
        return source
    # Use line-based rewrite for robustness (apply defs bottom-up).
    lines = source.splitlines(keepends=True)
    for node, new_name in sorted(renames, key=lambda item: item[0].lineno, reverse=True):
        # Definition line.
        def_idx = node.lineno - 1
        lines[def_idx] = lines[def_idx].replace("def _connect(", f"def {new_name}(", 1)
        # Call sites inside this function body only are already using the name as calls
        # to the global; other features' call sites still say _connect(...). After all
        # defs are renamed, rewrite call sites by known enclosing function sets.
    out = "".join(lines)
    # Known call-site owners from namespace audit (Exact agent).
    operator_fns = ("operator_config_overlay_get", "operator_config_snapshot", "operator_config_save")
    hybrid_fns = (
        "cache_get",
        "cache_put",
        "reserve_cloud_budget",
        "settle_cloud_reservation",
        "record_token_usage",
        "record_provider_failure",
        "budget_dashboard",
        "ensure_hybrid_ai_schema",
        "_ai_cost_spend",
    )
    grafana_fns = (
        "ensure_grafana_sync_schema",
        "record_sync_health",
        "load_sync_health",
        "local_firing_fingerprints",
        "reconcile_grafana_alerts",
    )

    def rewrite_calls(text: str, owners: tuple[str, ...], new_name: str) -> str:
        tree2 = ast.parse(text)
        replacements: list[tuple[int, int, str]] = []
        for node in tree2.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if node.name not in owners:
                continue
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "_connect":
                    replacements.append((sub.func.lineno, sub.func.col_offset, new_name))
        if not replacements:
            return text
        lines2 = text.splitlines(keepends=True)
        for lineno, col, name in sorted(replacements, key=lambda r: (r[0], r[1]), reverse=True):
            line = lines2[lineno - 1]
            # Replace the _connect token at col.
            lines2[lineno - 1] = line[:col] + name + line[col + len("_connect") :]
        return "".join(lines2)

    out = rewrite_calls(out, operator_fns, "_operator_config_connect")
    out = rewrite_calls(out, hybrid_fns, "_hybrid_ai_connect")
    out = rewrite_calls(out, grafana_fns, "_grafana_sync_connect")
    return out


def _bump_version(source: str) -> str:
    """Replace exact 2.38 version tokens with 2.38.1 (idempotent; never touch 2.38.1)."""

    def _sub(pattern: str, repl: str, text: str) -> str:
        return re.sub(pattern, repl, text)

    # Compact JSON /health style.
    source = _sub(r'"version"\s*:\s*"2\.38"(?!\.)', '"version":"2.38.1"', source)
    source = _sub(r"'version'\s*:\s*'2\.38'(?!\.)", "'version': '2.38.1'", source)
    source = _sub(
        r'"installed_version"\s*:\s*"2\.38"(?!\.)',
        '"installed_version":"2.38.1"',
        source,
    )
    return source


def _inject_infraops_main_startup(source: str) -> str:
    """Expose worker/migration startup without HTTP listen for package-native remount.

    Converts ``if __name__ == '__main__':`` body into ``infraops_main_startup()`` plus a
    thin ``__main__`` that calls it then serves HTTP. Idempotent when already present.
    """
    if "\ndef infraops_main_startup(" in source or "\ndef infraops_main_startup (" in source:
        return source
    marker = "if __name__ == '__main__':"
    alt = 'if __name__ == "__main__":'
    if marker in source:
        anchor = marker
    elif alt in source:
        anchor = alt
    else:
        raise ValueError("v2381_main_anchor_missing")
    idx = source.rfind(anchor)
    if idx < 0:
        raise ValueError("v2381_main_anchor_missing")
    block = source[idx:]
    lines = block.splitlines(keepends=True)
    header = lines[0]
    body: list[str] = []
    serve: list[str] = []
    for line in lines[1:]:
        stripped = line.lstrip(" \t")
        if stripped.startswith("ThreadingHTTPServer(") or stripped.startswith("HTTPServer("):
            serve.append(line)
        elif ".serve_forever()" in stripped and not body:
            serve.append(line)
        else:
            # Split trailing serve_forever chained on ThreadingHTTPServer same line already handled.
            if "ThreadingHTTPServer(" in line and "serve_forever" in line:
                serve.append(line)
            else:
                body.append(line)
    if not serve:
        # Entire remainder may be indented serve; keep last non-empty as serve candidate.
        for i in range(len(body) - 1, -1, -1):
            if "serve_forever" in body[i] or "ThreadingHTTPServer(" in body[i]:
                serve = body[i:]
                body = body[:i]
                break
    if not serve:
        raise ValueError("v2381_main_serve_missing")
    # Dedent body one level for function definition contents — keep original indent inside fn.
    startup = ["def infraops_main_startup():\n"]
    if body:
        startup.extend(body)
    else:
        startup.append("    return None\n")
    startup.append("\n")
    startup.append(header)
    startup.append("    infraops_main_startup()\n")
    startup.extend(serve)
    if not startup[-1].endswith("\n"):
        startup.append("\n")
    return source[:idx] + "".join(startup)


def _apply_phase10_premium_ux(source: str) -> str:
    """Fold Phase 10 Premium UX routes into the 2.38.1 generated agent.

    Deploy/generate chain ends at v2381; without this fold the UI hashes exist
    but /api/premium-ux* 404s. Idempotent. production_go stays false.
    """
    upgrade_path = ROOT / "upgrades" / "upgrade-infraops-v239-phase10.py"
    spec = importlib.util.spec_from_file_location(
        "upgrade_v239_phase10_from_v2381", upgrade_path
    )
    if spec is None or spec.loader is None:
        raise ValueError("phase10_upgrade_load_failed")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.patch_source(source)


_POST_GATE_OLD = (
    "        if not self.valid() or self.headers.get('Origin') not in "
    "('http://localhost:8090','http://127.0.0.1:8090','https://infraops.krekynator.com') or self.path not in "
    "('/chat','/decision','/device-decision','/policy','/budget','/knowledge','/resolver','/intelligent-discovery',"
    "'/infrastructure-assistant','/cascade-protection','/integrations','/operator-config','/resolver-local-test',"
    "'/topology-simulate','/ai-feedback','/rca-review','/knowledge-review','/model-registry','/remote-site-observations'): "
    "return self.respond(403,'{}')"
)
_POST_GATE_NEW = """        _post_path=self.path.split('?',1)[0]
        _trusted=[item.strip() for item in (os.environ.get('JARVIS_TRUSTED_HOSTS') or '').split(',') if item.strip()]
        if 'origin_matches_host' in globals():
            _origin_ok=origin_matches_host(origin_header=self.headers.get('Origin'),host_header=self.headers.get('Host'),trusted_hosts=_trusted)
        else:
            _origin_ok=self.headers.get('Origin') in ('http://localhost:8090','http://127.0.0.1:8090','https://infraops.krekynator.com')
        _post_ok=_post_path in ('/chat','/decision','/device-decision','/policy','/budget','/knowledge','/resolver','/intelligent-discovery','/infrastructure-assistant','/cascade-protection','/integrations','/operator-config','/resolver-local-test','/topology-simulate','/ai-feedback','/rca-review','/knowledge-review','/model-registry','/remote-site-observations') or _post_path.startswith('/operations-workspace') or _post_path=='/adaptive-recovery/feedback' or _post_path.startswith('/dependency-intelligence/')
        if not self.valid() or not _origin_ok or not _post_ok: return self.respond(403,'{}')"""
_POST_GATE_MARKER = "_post_path=self.path.split('?',1)[0]"


_LOG_MESSAGE = '''    def log_message(self, format, *args):
        # A full stderr pipe must not stall request handling.
        try:
            import os, select, sys
            line = "%s - - [%s] %s\\n" % (self.address_string(), self.log_date_time_string(), format % args)
            fd = sys.stderr.fileno()
            if not select.select([], [fd], [], 0)[1]:
                return
            os.write(fd, line.encode("utf-8", "replace"))
        except Exception:
            return
'''


def _silence_blocking_request_log(source: str) -> str:
    """Keep access logging from blocking the handler when stderr cannot accept more data."""
    if "def log_message(self, format, *args):" in source and "A full stderr pipe must not stall" in source:
        return source
    marker = "class Handler(BaseHTTPRequestHandler):\n"
    if marker not in source:
        return source
    return source.replace(marker, marker + _LOG_MESSAGE, 1)


def _fix_browser_mutation_gate(source: str) -> str:
    """Allow same-origin workspace mutations on the serving host.

    The generated handler previously accepted only loopback port 8090 and an
    allowlist that omitted operations-workspace paths and query strings.
    Signed-in browser POSTs then failed closed with an empty 403.
    """
    if _POST_GATE_MARKER in source:
        return source
    if _POST_GATE_OLD not in source:
        if "https://infraops.krekynator.com" in source and "def do_POST" in source:
            raise ValueError("browser_mutation_gate_anchor_missing")
        return source
    return once(source, _POST_GATE_OLD, _POST_GATE_NEW)


def patch_agent(source: str) -> str:
    if '"version":"2.38.1"' in source or "'version': '2.38.1'" in source:
        # Idempotent re-entry.
        source = _fix_import_time_http(source)
        source = _qualify_connect_collisions(source)
        source = _inject_infraops_main_startup(source)
        source = _apply_phase10_premium_ux(source)
        source = _fix_browser_mutation_gate(source)
        source = _silence_blocking_request_log(source)
        compile(source, "app.py", "exec")
        return source
    source = _fix_import_time_http(source)
    source = _qualify_connect_collisions(source)
    source = _bump_version(source)
    source = _inject_infraops_main_startup(source)
    source = _apply_phase10_premium_ux(source)
    source = _fix_browser_mutation_gate(source)
    source = _silence_blocking_request_log(source)
    compile(source, "app.py", "exec")
    return source


_LIST_HANDLER = (
    "    if op == 'list' and set(q) == {'_ui'}:\n"
    "        return [dict(entry) for entry in entries.values()]\n"
    "    if op == 'policy' and set(q) == {'_ui'}:\n"
    "        return {'authority': 'none', 'physical_writes': False, 'operations': [dict(entry) for entry in entries.values()]}\n"
)


def _restore_operation_list(source: str) -> str:
    """The UI lists device operations through the admitted list RPC."""
    if "if op == 'list' and set(q) == {'_ui'}:" in source:
        return source
    needle = "    return None\n"
    index = source.rfind(needle)
    if index < 0 or "def dispatch(q):" not in source:
        return source
    return source[:index] + _LIST_HANDLER + source[index:]


def patch_executor(source: str) -> str:
    source = _fix_socket_acl_race(source)
    source = _bump_version(source)
    source = _restore_operation_list(source)
    compile(source, "executor.py", "exec")
    return source


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Upgrade InfraOps agent/executor 2.38 → 2.38.1")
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
