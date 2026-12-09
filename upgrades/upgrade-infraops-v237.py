#!/usr/bin/env python3
"""Stage V2.37: refresh production write-path claim/finalize and readiness.

Re-embeds tip safety modules so later flattened definitions shadow v2.35/v2.36
copies. Adds /ready beyond /health and runs startup claim reconciliation.
"""
import argparse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("Missing or ambiguous upgrade anchor: " + old[:80])
    return source.replace(old, new, 1)


def flatten_module(block):
    """Drop package-relative imports, including multi-line ``from .x import (`` blocks."""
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
        if stripped.startswith("from ."):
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


def _safety_modules():
    # Order matters: authority/ledger first, then contracts/enrollment, then adapters.
    return "\n".join(
        (
            _load("recovery_authority"),
            _load("execution_admission"),
            _load("software_recovery_ledger"),
            _load("software_rollback_contracts"),
            _load("enrollment_lifecycle"),
            _load("production_device_adapters"),
            _load("routeros_access_repair"),
        )
    )


READY_ROUTE = '''
        if self.path.split('?',1)[0]=='/ready':
            try:
                stop_active = unified_executor_stop_active() is True
            except Exception:
                stop_active = True
            db_path = Path(os.environ.get('INFRAOPS_AGENT_STOP_DATABASE',''))
            trusted = False
            unresolved = 0
            quarantined = 0
            recovery_mode = None
            try:
                trusted = bool(trusted_agent_database(db_path))
                if trusted and db_path.is_file():
                    with closing(sqlite3.connect(db_path.as_uri()+'?mode=ro', uri=True, timeout=1)) as db:
                        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_execution_claims'").fetchone():
                            unresolved = int(db.execute(
                                "SELECT COUNT(*) FROM recovery_execution_claims WHERE state IN ('executing','verifying','quarantined','reconciliation_required')"
                            ).fetchone()[0])
                            quarantined = int(db.execute(
                                "SELECT COUNT(*) FROM recovery_execution_claims WHERE state='quarantined'"
                            ).fetchone()[0])
                        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'").fetchone():
                            row = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 1").fetchone()
                            if row:
                                settings = json.loads(row[0])
                                if isinstance(settings, dict):
                                    mode = settings.get('auto_mode')
                                    if isinstance(mode, str) and mode in ('off','safe','full','observe'):
                                        recovery_mode = mode
            except Exception:
                trusted = False
            deployed_release = os.environ.get('INFRAOPS_DEPLOYED_COMMIT')
            if not (
                isinstance(deployed_release, str)
                and len(deployed_release) == 40
                and all(c in '0123456789abcdef' for c in deployed_release)
            ):
                deployed_release = None
            ready = (stop_active is False) and trusted is True and unresolved == 0
            payload = {
                "ready": ready,
                "unified_stop_active": stop_active,
                "trusted_database": trusted,
                "unresolved_claims": unresolved,
                "quarantined_claims": quarantined,
                "version": "2.37",
                "installed_version": "2.37",
                "deployed_release": deployed_release,
                "recovery_mode": recovery_mode,
                "adapter_acceptance": "unenrolled",
                "production_writes_authorized": False,
            }
            body = json.dumps(payload, sort_keys=True).encode()
            self.send_response(200 if ready else 503)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
'''


STARTUP_RECONCILE = '''
def _infraops_startup_claim_reconciliation():
    """Reconcile orphaned execution claims before recovery workers continue."""
    database = Path(os.environ.get('INFRAOPS_AGENT_STOP_DATABASE', ''))
    instance = os.environ.get('INFRAOPS_EXECUTOR_ID') or ('startup:%s' % os.getpid())
    try:
        result = reconcile_orphaned_claims(database, startup_instance_id=instance, active_executor_ids=())
        print('startup_reconciliation', result.get('status'), flush=True)
        return result
    except Exception as exc:
        print('startup_reconciliation_failed', type(exc).__name__, flush=True)
        return {"status": "error", "error": type(exc).__name__}

'''


def patch_agent(source):
    if '"version":"2.36"' in source:
        source = once(source, '"version":"2.36"', '"version":"2.37"')
    elif '"version":"2.35"' in source:
        source = once(source, '"version":"2.35"', '"version":"2.37"')
    else:
        raise ValueError("Expected version 2.35 or 2.36 to bump")
    marker = "class Handler("
    if source.count(marker) != 1:
        raise ValueError("Missing Handler class")
    source = once(source, marker, _safety_modules() + "\n" + STARTUP_RECONCILE + marker)
    if "self.path.split('?',1)[0]=='/ready'" not in source and 'path == "/ready"' not in source:
        get_anchor = "    def do_GET(self):"
        if source.count(get_anchor) != 1:
            raise ValueError("Missing do_GET")
        source = once(source, get_anchor, get_anchor + READY_ROUTE)
    # Definition text contains the call substring; require a second occurrence.
    if source.count("_infraops_startup_claim_reconciliation()") < 2:
        # Hook immediately before the unique HTTP server construction / serve call.
        if source.count("httpd.serve_forever()") == 1:
            source = once(
                source,
                "httpd.serve_forever()",
                "_infraops_startup_claim_reconciliation()\nhttpd.serve_forever()",
            )
        elif source.count("ThreadingHTTPServer((") == 1:
            source = once(
                source,
                "ThreadingHTTPServer((",
                "_infraops_startup_claim_reconciliation()\nThreadingHTTPServer((",
            )
        elif source.count("HTTPServer((") == 1:
            source = once(
                source,
                "HTTPServer((",
                "_infraops_startup_claim_reconciliation()\nHTTPServer((",
            )
        else:
            raise ValueError("Missing unique HTTP serve_forever hook for startup reconciliation")
    compile(source, "app.py", "exec")
    return source


def patch_executor(source):
    anchor = "def decide(ident,action,source='manual'):"
    if source.count(anchor) != 1:
        alt = "def decide(ident, action, source='manual'):"
        if source.count(alt) == 1:
            anchor = alt
        else:
            raise ValueError("Missing decide() anchor")
    source = once(source, anchor, _safety_modules() + "\n" + anchor)
    compile(source, "executor.py", "exec")
    return source


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("agent", type=Path)
    parser.add_argument("executor", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    outputs = {
        "app.py": patch_agent(args.agent.read_text(encoding="utf-8")),
        "executor.py": patch_executor(args.executor.read_text(encoding="utf-8")),
    }
    args.output.mkdir(mode=0o700)
    for name, content in outputs.items():
        path = args.output / name
        path.touch(mode=0o600, exist_ok=False)
        path.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    main()
