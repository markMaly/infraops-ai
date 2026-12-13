"""V2.38.1 package-remount executor entrypoint.

Separate privilege plane from the public agent. Import must not listen on
propose.sock. Socket ACL uses umask-before-bind + chmod 0o600 + peer UID auth.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from pathlib import Path


def propose_sock_path() -> str:
    configured = os.environ.get("INFRAOPS_EXECUTOR_PROPOSE_SOCK") or "/run/infraops-executor/propose.sock"
    if not isinstance(configured, str) or not configured.startswith("/") or len(configured) > 4096:
        raise SystemExit("Invalid INFRAOPS_EXECUTOR_PROPOSE_SOCK")
    return configured


def peer_authorized(conn: socket.socket) -> bool:
    from resolver.executor_guard import executor_rpc_peer_authorized

    return bool(executor_rpc_peer_authorized(conn))


def bind_propose_socket(path: str) -> socket.socket:
    """Bind propose.sock without an insecure-mode race window."""
    parent = Path(path).parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        if Path(path).is_socket() or Path(path).exists():
            Path(path).unlink()
    except FileNotFoundError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    prev = os.umask(0o077)
    try:
        server.bind(path)
    finally:
        os.umask(prev)
    try:
        os.chmod(path, 0o600)
    except OSError:
        server.close()
        raise
    mode = Path(path).stat().st_mode & 0o777
    if mode & 0o177:
        server.close()
        raise SystemExit("propose_sock_insecure_mode")
    server.listen(32)
    return server


def serve_forever(dispatch) -> None:
    path = propose_sock_path()
    server = bind_propose_socket(path)
    print("executor_listening " + path, flush=True)
    while True:
        conn, _addr = server.accept()
        with conn:
            try:
                if not peer_authorized(conn):
                    try:
                        conn.sendall(b'{"error":"peer_unauthorized"}\n')
                    except OSError:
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
                except Exception as exc:  # noqa: BLE001 — RPC boundary
                    result = {"error": type(exc).__name__ + ":" + str(exc)[:500]}
                conn.sendall((json.dumps(result, default=str) + "\n").encode())
            except Exception as exc:  # noqa: BLE001 — RPC boundary
                try:
                    conn.sendall((json.dumps({"error": type(exc).__name__}) + "\n").encode())
                except OSError:
                    pass


def _default_dispatch(request: dict):
    from resolver.executor_guard import executor_rpc_admitted, executor_rpc_stop_admitted

    op = request.get("_ui") or request.get("op")
    if not executor_rpc_stop_admitted(op):
        return {"error": "emergency_stop_or_quarantine"}
    if not executor_rpc_admitted(op):
        return {"error": "rpc_not_admitted"}
    # Remount transitional: privileged ops require an injected dispatch module.
    mod_name = (os.environ.get("INFRAOPS_EXECUTOR_DISPATCH_MODULE") or "").strip()
    if not mod_name:
        return {"error": "executor_dispatch_module_required", "op": op}
    import importlib

    mod = importlib.import_module(mod_name)
    fn = getattr(mod, "dispatch", None)
    if not callable(fn):
        return {"error": "executor_dispatch_missing"}
    return fn(request)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--check-import-safe":
        # Touch peer helpers without binding.
        _ = propose_sock_path()
        print("executor_import_safe_ok", flush=True)
        return 0
    if os.geteuid() != 0 and (os.environ.get("INFRAOPS_ALLOW_NONROOT_EXECUTOR") or "") != "1":
        # Production executor remains the privileged plane; remount hermetic tests may opt in.
        raise SystemExit("executor_requires_root_or_explicit_nonroot_allow")
    serve_forever(_default_dispatch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
