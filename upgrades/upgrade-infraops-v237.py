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


def once_if_present(source, old, new):
    """Apply a unique replacement when the anchor exists; no-op when absent.

    Used for hermetic/process-isolation overrides that appear only in the full
    upgrade-chain artifacts, not in minimal unit-test fixtures.
    """
    count = source.count(old)
    if count == 0:
        return source
    if count != 1:
        raise ValueError("Ambiguous upgrade anchor: " + old[:80])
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


def _safety_modules():
    # Order matters: authority/ledger first, then contracts/enrollment, then adapters.
    # P2-B policy modules precede execution_admission so flattened claim_execution
    # can resolve evaluate_and_enforce / default_freeze_policy via globals()
    # after package imports are stripped.
    return "\n".join(
        (
            _load("recovery_authority"),
            _load("domain/policies/freeze"),
            _load("operating_modes"),
            _load("domain/policies/advisory"),
            _load("domain/policies/enforcement"),
            _load("execution_admission"),
            _load("software_recovery_ledger"),
            _load("software_rollback_planning"),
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
            verifying_pending = 0
            enrollment_active = 0
            jira_backlog = 0
            recovery_mode = None
            ai_mode = None
            emergency_stop_setting = None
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
                            verifying_pending = int(db.execute(
                                "SELECT COUNT(*) FROM recovery_execution_claims WHERE state='verifying'"
                            ).fetchone()[0])
                        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'").fetchone():
                            row = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 1").fetchone()
                            if row:
                                settings = json.loads(row[0])
                                if isinstance(settings, dict):
                                    mode = settings.get('auto_mode')
                                    if isinstance(mode, str) and mode in ('off','safe','full','observe'):
                                        recovery_mode = mode
                                    if isinstance(settings.get('ai_mode'), str):
                                        ai_mode = settings.get('ai_mode')
                                    if type(settings.get('emergency_stop')) is bool:
                                        emergency_stop_setting = settings.get('emergency_stop')
                        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='jira_outbox'").fetchone():
                            jira_backlog = int(db.execute(
                                "SELECT COUNT(*) FROM jira_outbox WHERE status IN ('pending','claimed','uncertain')"
                            ).fetchone()[0])
                        elif db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='jira_delivery'").fetchone():
                            jira_backlog = int(db.execute(
                                "SELECT COUNT(*) FROM jira_delivery WHERE state IN ('claimed','uncertain','read_retry')"
                            ).fetchone()[0])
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
            production_writes_authorized = False
            # Same resolution as execution_admission._operating_mode_blocks_mutations.
            operating_env = os.environ.get('INFRAOPS_OPERATING_MODE')
            if operating_env is not None and str(operating_env).strip() == '':
                operating_env = None
            if not operating_env:
                dep = (os.environ.get('INFRAOPS_DEPLOYMENT') or '').strip().lower()
                staging = (os.environ.get('INFRAOPS_STAGING') or '').strip().lower()
                hermetic = dep == 'test' or staging in ('1', 'true', 'yes')
                cfg_path = os.environ.get('INFRAOPS_PRODUCTION_CONFIG')
                if not hermetic and cfg_path:
                    cfg_file = Path(cfg_path)
                    try:
                        if cfg_file.is_file():
                            cfg_payload = json.loads(cfg_file.read_text(encoding='utf-8'))
                            if isinstance(cfg_payload, dict) and cfg_payload.get('operating_mode') is not None:
                                operating_env = str(cfg_payload.get('operating_mode'))
                        else:
                            operating_env = 'shadow'  # explicit missing path → fail-closed
                    except Exception:
                        operating_env = 'shadow'
            shadow_aliases = ('shadow', 'shadow_mode', 'monitoring', 'monitoring_only', 'observe', 'mode3', 'mode_3', '3')
            automatic_aliases = ('without_rollback', 'automatic', 'mode2', 'mode_2', '2')
            autonomous_aliases = ('with_rollback', 'autonomous', 'mode1', 'mode_1', '1')
            operating_mode_name = None
            shadow_mode_enforced = False
            if operating_env:
                operating_key = operating_env.strip().lower().replace(' ', '_').replace('-', '_')
                if operating_key in shadow_aliases:
                    operating_mode_name = 'Monitoring Only'
                    shadow_mode_enforced = True
                elif operating_key in automatic_aliases:
                    operating_mode_name = 'Automatic'
                elif operating_key in autonomous_aliases:
                    operating_mode_name = 'Autonomous'
                else:
                    operating_mode_name = 'Monitoring Only'
                    shadow_mode_enforced = True
            openai_secret_present = False
            try:
                secret = Path('/run/secrets/openai')
                openai_secret_present = secret.is_file() and secret.stat().st_size > 0
            except OSError:
                openai_secret_present = False
            mutations_allowed = (stop_active is False) and (shadow_mode_enforced is False) and (production_writes_authorized is True)
            ops_blocked = (
                stop_active is True
                or trusted is not True
                or quarantined > 0
                or verifying_pending > 0
                or recovery_mode in (None, 'off', 'observe')
                or production_writes_authorized is not True
                or shadow_mode_enforced is True
            )
            # Never claim auto recovery available when all ops are blocked.
            auto_recovery_available = (ops_blocked is False) and recovery_mode == 'full'
            # AUD-R3-02: runtime verification of effective UID for the public agent.
            try:
                effective_uid = int(os.geteuid())
            except Exception:
                effective_uid = None
            require_non_root = os.environ.get('INFRAOPS_REQUIRE_NON_ROOT_AGENT') == '1'
            privilege_isolated = effective_uid is not None and effective_uid != 0
            if require_non_root and not privilege_isolated:
                ready = False
            # SEC-16 F-01: never expose secret filesystem paths on any /ready view.
            effective_runtime = {
                "operating_mode": operating_env,
                "operating_mode_name": operating_mode_name,
                "shadow_mode_enforced": shadow_mode_enforced,
                "mutations_allowed": mutations_allowed,
                "physical_writes_authorized": production_writes_authorized,
                "ai_mode": ai_mode,
                "recovery_mode": recovery_mode,
                "emergency_stop": stop_active if emergency_stop_setting is None else emergency_stop_setting,
                "openai_secret_present": openai_secret_present,
                "cloud_only_ai_ready": False,
                "ai_inference_blocker": "deployment_bound_model_acceptance_unavailable",
                "effective_uid": effective_uid,
                "privilege_isolated": privilege_isolated,
            }
            authorized = False
            try:
                authorized = bool(self.application_admin_authorized())
            except Exception:
                authorized = False
            if not authorized:
                # Public health/LB probe only — no ops posture / AI secret disclosure.
                payload = {
                    "ready": ready,
                    "status": "ready" if ready else "not_ready",
                    "version": "2.37",
                    "installed_version": "2.37",
                    "probe": True,
                    "detail": "auth_required",
                    "effective_uid": effective_uid,
                    "privilege_isolated": privilege_isolated,
                }
            else:
                payload = {
                    "ready": ready,
                    "unified_stop_active": stop_active,
                    "trusted_database": trusted,
                    "unresolved_claims": unresolved,
                    "quarantined_claims": quarantined,
                    "verifying_pending_claims": verifying_pending,
                    "enrollment_active": enrollment_active,
                    "jira_backlog": jira_backlog,
                    "ops_blocked": ops_blocked,
                    "auto_recovery_available": auto_recovery_available,
                    "version": "2.37",
                    "installed_version": "2.37",
                    "deployed_release": deployed_release,
                    "recovery_mode": recovery_mode,
                    "operating_mode": operating_mode_name,
                    "adapter_acceptance": "unenrolled",
                    "production_writes_authorized": production_writes_authorized,
                    "shadow_mode_enforced": shadow_mode_enforced,
                    "physical_writes_blocked": production_writes_authorized is not True,
                    "openai_secret_present": openai_secret_present,
                    "ai_mode": ai_mode,
                    "effective_uid": effective_uid,
                    "privilege_isolated": privilege_isolated,
                    "effective_runtime": effective_runtime,
                    "safety": {
                        "SHADOW_MODE_ENFORCED": shadow_mode_enforced is True,
                        "PHYSICAL_WRITES_BLOCKED": production_writes_authorized is not True,
                        "CLOUD_ONLY_AI_READY": effective_runtime["cloud_only_ai_ready"] is True,
                        "mutations_allowed": mutations_allowed,
                        "PRIVILEGE_ISOLATED": privilege_isolated is True,
                    },
                    "probe": False,
                    "detail": "full",
                }
            body = json.dumps(payload, sort_keys=True).encode()
            self.send_response(200 if ready else 503)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            if 'apply_security_headers' in globals():
                apply_security_headers(self.send_header, 'application/json')
            else:
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.send_header('X-Frame-Options', 'DENY')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
'''


STARTUP_RECONCILE = '''
def _infraops_startup_claim_reconciliation():
    """Reconcile orphaned execution claims before recovery workers continue."""
    # AUD-R3-02: fail closed when production requires a non-root public agent.
    if os.environ.get("INFRAOPS_REQUIRE_NON_ROOT_AGENT") == "1" and os.geteuid() == 0:
        raise SystemExit("privilege_isolation_failed:agent_euid_root")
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


PROPOSE_SOCK_CONNECT = "s.connect('/run/infraops-executor/propose.sock')"
PROPOSE_SOCK_CONNECT_ENV = (
    "s.connect((os.environ.get('INFRAOPS_EXECUTOR_PROPOSE_SOCK') "
    "or '/run/infraops-executor/propose.sock'))"
)

EXECUTOR_MAIN = '''
if "entries" not in globals():
    entries = {}


def _infraops_propose_sock_path():
    configured = os.environ.get("INFRAOPS_EXECUTOR_PROPOSE_SOCK") or "/run/infraops-executor/propose.sock"
    if not isinstance(configured, str) or not configured.startswith("/") or len(configured) > 4096:
        raise SystemExit("Invalid INFRAOPS_EXECUTOR_PROPOSE_SOCK")
    return configured


def _infraops_executor_peer_ok(conn):
    """AUD-R3-02: authenticate propose.sock peers via SO_PEERCRED UID allowlist."""
    import re as _re
    import struct as _struct
    import socket as _socket
    raw_uid = os.environ.get("INFRAOPS_AGENT_DATABASE_UID", str(os.geteuid()))
    if not _re.fullmatch(r"[0-9]{1,10}", str(raw_uid)):
        return False
    allowed = {int(raw_uid)}
    extra = os.environ.get("INFRAOPS_EXECUTOR_PEER_UIDS") or ""
    for part in extra.split(","):
        part = part.strip()
        if _re.fullmatch(r"[0-9]{1,10}", part):
            allowed.add(int(part))
    try:
        if "executor_rpc_peer_authorized" in globals():
            return bool(executor_rpc_peer_authorized(conn))
        so_peercred = getattr(_socket, "SO_PEERCRED", 17)
        creds = conn.getsockopt(_socket.SOL_SOCKET, so_peercred, _struct.calcsize("3i"))
        _pid, uid, _gid = _struct.unpack("3i", creds)
        return int(uid) in allowed
    except Exception:
        return False


def _infraops_executor_serve():
    import socket as _socket
    path = _infraops_propose_sock_path()
    parent = Path(path).parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        if Path(path).is_socket() or Path(path).exists():
            Path(path).unlink()
    except FileNotFoundError:
        pass
    server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    server.bind(path)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass
    server.listen(32)
    print("executor_listening " + path, flush=True)
    while True:
        conn, _addr = server.accept()
        with conn:
            try:
                if not _infraops_executor_peer_ok(conn):
                    try:
                        conn.sendall(b'{"error":"peer_unauthorized"}\\n')
                    except Exception:
                        pass
                    continue
                raw = conn.makefile("rb").readline(1048576)
                if not raw:
                    continue
                request = json.loads(raw.decode())
                try:
                    result = dispatch(request)
                    if result is None:
                        result = {"error": "unsupported_operation"}
                except Exception as exc:
                    result = {"error": type(exc).__name__ + ":" + str(exc)[:500]}
                try:
                    log_path = os.environ.get("INFRAOPS_EXECUTOR_RPC_LOG")
                    if isinstance(log_path, str) and log_path.startswith("/") and len(log_path) <= 4096:
                        meta = {
                            "request": request,
                            "result": result,
                            "admitted": bool(executor_rpc_admitted(request.get("_ui"))),
                            "multi_quarantine": bool(executor_multi_quarantine_active()),
                            "fencing": os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING"),
                            "stop_db": os.environ.get("INFRAOPS_AGENT_STOP_DATABASE"),
                        }
                        try:
                            _dbp = Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE") or "")
                            meta["trusted_db"] = bool(trusted_agent_database(_dbp))
                            if meta["trusted_db"]:
                                with closing(sqlite3.connect(_dbp.as_uri() + "?mode=ro", uri=True, timeout=1)) as _db:
                                    meta["forward_q"] = bool(forward_recovery_quarantine(_db))
                                    meta["distributed_q"] = bool(distributed_coordination_quarantine(_db))
                                    _has_multi = _db.execute(
                                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_multi_gate'"
                                    ).fetchone()
                                    meta["multi_gate"] = bool(
                                        _has_multi
                                        and _db.execute("SELECT 1 FROM recovery_multi_gate LIMIT 1").fetchone()
                                    )
                                    meta["tables"] = [
                                        r[0]
                                        for r in _db.execute(
                                            "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
                                        ).fetchall()
                                    ]
                        except Exception as trust_exc:
                            meta["trusted_db_error"] = type(trust_exc).__name__ + ":" + str(trust_exc)[:200]
                        with open(log_path, "a", encoding="utf-8") as log:
                            log.write(json.dumps(meta, default=str)[:5000] + "\\n")
                except Exception:
                    pass
                conn.sendall((json.dumps(result, default=str) + "\\n").encode())
            except Exception as exc:
                try:
                    conn.sendall((json.dumps({"error": type(exc).__name__}) + "\\n").encode())
                except Exception:
                    pass


if __name__ == "__main__":
    _infraops_executor_serve()
'''


def patch_agent(source):
    if '"version":"2.36"' in source:
        source = once(source, '"version":"2.36"', '"version":"2.37"')
    elif '"version":"2.35"' in source:
        source = once(source, '"version":"2.35"', '"version":"2.37"')
    else:
        raise ValueError("Expected version 2.35 or 2.36 to bump")
    # PR21-AUD-007: hermetic/process isolation overrides (production defaults unchanged).
    # Full chain artifacts carry these anchors; minimal unit fixtures do not.
    source = once_if_present(
        source,
        "DB='/data/history.db'",
        "DB=(os.environ.get('INFRAOPS_AGENT_DATABASE') or '/data/history.db')",
    )
    source = once_if_present(
        source,
        "INBOX=Path('/data/incidents-inbox')",
        "INBOX=Path(os.environ.get('INFRAOPS_INCIDENTS_INBOX') or '/data/incidents-inbox')",
    )
    source = once_if_present(
        source,
        "def valid(self): return self.headers.get('Host') in ('localhost:8090','127.0.0.1:8090')",
        "def valid(self):\n"
        "        port=os.environ.get('INFRAOPS_AGENT_HTTP_PORT') or '8090'\n"
        "        return self.headers.get('Host') in ('localhost:'+port,'127.0.0.1:'+port,'localhost:8090','127.0.0.1:8090')",
    )
    sock_hits = source.count(PROPOSE_SOCK_CONNECT)
    if sock_hits == 2:
        source = source.replace(PROPOSE_SOCK_CONNECT, PROPOSE_SOCK_CONNECT_ENV)
    elif sock_hits != 0:
        raise ValueError("Expected two propose.sock connects (or none in fixtures)")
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
        elif source.count("ThreadingHTTPServer(('0.0.0.0',8090),Handler)") == 1:
            # SEC-06 / SEC-16 F-03: default loopback; override only when intentionally exposed.
            source = once(
                source,
                "ThreadingHTTPServer(('0.0.0.0',8090),Handler)",
                "_infraops_startup_claim_reconciliation()\nThreadingHTTPServer(((os.environ.get('JARVIS_HTTP_BIND') or '127.0.0.1').strip() or '127.0.0.1',int(os.environ.get('INFRAOPS_AGENT_HTTP_PORT') or '8090')),Handler)",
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
    elif source.count("ThreadingHTTPServer(('0.0.0.0',8090),Handler)") == 1:
        source = once(
            source,
            "ThreadingHTTPServer(('0.0.0.0',8090),Handler)",
            "ThreadingHTTPServer(((os.environ.get('JARVIS_HTTP_BIND') or '127.0.0.1').strip() or '127.0.0.1',int(os.environ.get('INFRAOPS_AGENT_HTTP_PORT') or '8090')),Handler)",
        )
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
    # Hermetic/process isolation: absolute executor home for snapshot store trust.
    # Production default remains Path('.') (or deploy layout); override must be absolute.
    source = once_if_present(
        source,
        "BASE = Path('.')",
        "BASE=(Path(os.environ['INFRAOPS_EXECUTOR_BASE']).resolve() if isinstance(os.environ.get('INFRAOPS_EXECUTOR_BASE'),str) and os.environ.get('INFRAOPS_EXECUTOR_BASE','').startswith('/') and len(os.environ.get('INFRAOPS_EXECUTOR_BASE',''))<=4096 else Path('.'))",
    )
    ssh_anchor = (
        "    try:\n"
        "        result = subprocess.run(\n"
        "            ['/usr/bin/ssh', '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',\n"
        "             '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',\n"
        "             'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command],\n"
    )
    ssh_repl = (
        "    try:\n"
        "        ssh_bin = os.environ.get('INFRAOPS_SSH_BIN') or '/usr/bin/ssh'\n"
        "        if not isinstance(ssh_bin, str) or not ssh_bin.startswith('/') or len(ssh_bin) > 4096:\n"
        "            raise ValueError('Invalid INFRAOPS_SSH_BIN')\n"
        "        result = subprocess.run(\n"
        "            [ssh_bin, '-F', str(BASE / 'ssh-v222.conf'), '-o', 'BatchMode=yes',\n"
        "             '-o', 'StrictHostKeyChecking=yes', '-o', 'ConnectTimeout=5', '-o',\n"
        "             'ClearAllForwardings=yes', '-o', 'RequestTTY=no', '--', alias, command],\n"
    )
    source = once_if_present(source, ssh_anchor, ssh_repl)
    if "def _infraops_executor_serve(" not in source:
        source = source.rstrip() + "\n" + EXECUTOR_MAIN
    else:
        # AUD-R3-02: upgrade already-patched executors with peercred gate.
        if "def _infraops_executor_peer_ok(" not in source:
            helper = EXECUTOR_MAIN.split("def _infraops_executor_serve():", 1)[0].rstrip() + "\n\n"
            source = source.rstrip() + "\n" + helper
        if "_infraops_executor_peer_ok(conn)" not in source:
            source = once(
                source,
                "conn, _addr = server.accept()\n        with conn:\n            try:\n                raw = conn.makefile(\"rb\").readline(1048576)",
                "conn, _addr = server.accept()\n        with conn:\n            try:\n                if not _infraops_executor_peer_ok(conn):\n                    try:\n                        conn.sendall(b'{\"error\":\"peer_unauthorized\"}\\n')\n                    except Exception:\n                        pass\n                    continue\n                raw = conn.makefile(\"rb\").readline(1048576)",
            )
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
