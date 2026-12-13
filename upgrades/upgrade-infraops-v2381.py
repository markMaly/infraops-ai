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
    source = once_if_present(source, '"version":"2.38"', '"version":"2.38.1"')
    source = once_if_present(source, "'version': '2.38'", "'version': '2.38.1'")
    source = once_if_present(source, '"version": "2.38"', '"version": "2.38.1"')
    source = once_if_present(source, '"installed_version": "2.38"', '"installed_version": "2.38.1"')
    # Broader replace for health payloads that still say 2.38 uniquely.
    if '"version":"2.38"' in source:
        source = source.replace('"version":"2.38"', '"version":"2.38.1"')
    if re.search(r'"version"\s*:\s*"2\.38"', source) and "2.38.1" not in source:
        source = re.sub(r'"version"\s*:\s*"2\.38"', '"version":"2.38.1"', source, count=1)
    return source


def patch_agent(source: str) -> str:
    if '"version":"2.38.1"' in source or "'version': '2.38.1'" in source:
        # Idempotent re-entry.
        source = _fix_import_time_http(source)
        source = _qualify_connect_collisions(source)
        compile(source, "app.py", "exec")
        return source
    source = _fix_import_time_http(source)
    source = _qualify_connect_collisions(source)
    source = _bump_version(source)
    compile(source, "app.py", "exec")
    return source


def patch_executor(source: str) -> str:
    source = _fix_socket_acl_race(source)
    source = _bump_version(source)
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
