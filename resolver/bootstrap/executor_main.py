"""V2.38.1 package-native executor entrypoint.

Separate privilege plane from the public agent. Import must not listen on
propose.sock. Socket ACL: umask-before-bind + chmod 0o600 + POSIX ACL for the
agent UID (root keeps ownership) + SO_PEERCRED peer UID auth.

Default dispatch: ``resolver.bootstrap.executor_dispatch`` (no mandatory
``INFRAOPS_EXECUTOR_DISPATCH_MODULE``). Optional env override remains for labs.
"""
from __future__ import annotations

import ctypes
import importlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
from pathlib import Path

DEFAULT_DISPATCH_MODULE = "resolver.bootstrap.executor_dispatch"
_ACL_TYPE_ACCESS = 0x8000
_ACL_EA_VERSION = 2
_ACL_USER_OBJ = 0x01
_ACL_USER = 0x02
_ACL_GROUP_OBJ = 0x04
_ACL_MASK = 0x10
_ACL_OTHER = 0x20
_ACL_READ = 0x04
_ACL_WRITE = 0x02
_ACL_EXECUTE = 0x01


def propose_sock_path() -> str:
    configured = os.environ.get("INFRAOPS_EXECUTOR_PROPOSE_SOCK") or "/run/infraops-executor/propose.sock"
    if not isinstance(configured, str) or not configured.startswith("/") or len(configured) > 4096:
        raise SystemExit("Invalid INFRAOPS_EXECUTOR_PROPOSE_SOCK")
    return configured


def peer_authorized(conn: socket.socket) -> bool:
    from resolver.executor_guard import executor_rpc_peer_authorized

    return bool(executor_rpc_peer_authorized(conn))


def _agent_peer_uid() -> int | None:
    raw = (os.environ.get("INFRAOPS_AGENT_DATABASE_UID") or "").strip()
    if not re.fullmatch(r"[0-9]{1,10}", raw):
        return None
    return int(raw)


def _perm_bits(spec: str) -> int:
    bits = 0
    if "r" in spec:
        bits |= _ACL_READ
    if "w" in spec:
        bits |= _ACL_WRITE
    if "x" in spec:
        bits |= _ACL_EXECUTE
    return bits


def _build_acl_xattr(*, owner_perm: str, named_users: list[tuple[int, str]], other_perm: str = "---") -> bytes:
    """Encode a Linux system.posix_acl_access extended attribute."""
    entries: list[tuple[int, int, int]] = [
        (_ACL_USER_OBJ, _perm_bits(owner_perm), 0xFFFFFFFF),
    ]
    mask = 0
    for uid, perm in named_users:
        p = _perm_bits(perm)
        mask |= p
        entries.append((_ACL_USER, p, int(uid)))
    entries.append((_ACL_GROUP_OBJ, 0, 0xFFFFFFFF))
    entries.append((_ACL_MASK, mask or _perm_bits(owner_perm), 0xFFFFFFFF))
    entries.append((_ACL_OTHER, _perm_bits(other_perm), 0xFFFFFFFF))
    buf = struct.pack("<I", _ACL_EA_VERSION)
    for tag, perm, qual in entries:
        buf += struct.pack("<HHI", tag, perm, qual & 0xFFFFFFFF)
    return buf


def _set_posix_acl_xattr(path: Path, *, owner_perm: str, named_users: list[tuple[int, str]]) -> bool:
    try:
        payload = _build_acl_xattr(owner_perm=owner_perm, named_users=named_users)
        os.setxattr(path, "system.posix_acl_access", payload, follow_symlinks=False)
        return True
    except OSError:
        return False


def _set_posix_acl(path: Path, *, owner_perm: str, named_users: list[tuple[int, str]]) -> bool:
    """Apply POSIX ACL. Prefer setfacl / libacl; fall back to pure setxattr."""
    if named_users:
        text_parts = [f"u::{owner_perm}"]
        text_parts.extend(f"u:{uid}:{perm}" for uid, perm in named_users)
        text_parts.append("g::---")
        mask = 0
        for _uid, perm in named_users:
            mask |= _perm_bits(perm)
        mask_spec = (
            ("r" if mask & _ACL_READ else "-")
            + ("w" if mask & _ACL_WRITE else "-")
            + ("x" if mask & _ACL_EXECUTE else "-")
        )
        text_parts.append(f"m::{mask_spec}")
        text_parts.append("o::---")
        text = ",".join(text_parts)
        setfacl = shutil.which("setfacl")
        if setfacl:
            proc = subprocess.run(
                [setfacl, "-m", text, str(path)],
                capture_output=True,
                text=True,
            )
            if proc.returncode == 0:
                return True
        try:
            lib = ctypes.CDLL("libacl.so.1")
            lib.acl_from_text.argtypes = [ctypes.c_char_p]
            lib.acl_from_text.restype = ctypes.c_void_p
            lib.acl_set_file.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
            lib.acl_set_file.restype = ctypes.c_int
            lib.acl_free.argtypes = [ctypes.c_void_p]
            lib.acl_free.restype = ctypes.c_int
            acl = lib.acl_from_text(text.encode("ascii"))
            if acl:
                try:
                    if lib.acl_set_file(str(path).encode("utf-8"), _ACL_TYPE_ACCESS, acl) == 0:
                        return True
                finally:
                    lib.acl_free(acl)
        except (OSError, AttributeError, TypeError, ValueError):
            pass
    return _set_posix_acl_xattr(path, owner_perm=owner_perm, named_users=named_users)


def apply_propose_sock_acl(path: str, agent_uid: int | None = None) -> dict:
    """Keep root ownership; grant agent UID narrowly scoped ACL (FIX-111).

    Directory: ``u:<uid>:rx``. Socket: ``u:<uid>:rw``. Mode bits stay 0700/0600.
    Optional ``INFRAOPS_EXECUTOR_SOCK_ACL_EXTRA_UIDS`` (comma UIDs) for peercred
    negative tests that need filesystem connectability without authz.
    """
    sock = Path(path)
    parent = sock.parent
    configured = agent_uid if agent_uid is not None else _agent_peer_uid()
    uid = configured if configured is not None else os.geteuid()
    evidence: dict = {
        "path": str(sock),
        "parent": str(parent),
        "agent_uid": uid,
        "ok": False,
        "dir_acl": False,
        "sock_acl": False,
        "owner_uid": None,
        "mode": None,
    }
    if uid == os.geteuid():
        # Same-UID lab: chmod 0600 alone is sufficient; no ACL required.
        evidence["ok"] = True
        evidence["skipped_same_uid"] = True
        return evidence
    extras: list[int] = []
    extra_raw = (os.environ.get("INFRAOPS_EXECUTOR_SOCK_ACL_EXTRA_UIDS") or "").strip()
    for part in extra_raw.split(","):
        part = part.strip()
        if re.fullmatch(r"[0-9]{1,10}", part):
            extras.append(int(part))
    named_dir = [(uid, "rx")] + [(e, "rx") for e in extras]
    named_sock = [(uid, "rw")] + [(e, "rw") for e in extras]
    evidence["dir_acl"] = _set_posix_acl(parent, owner_perm="rwx", named_users=named_dir)
    evidence["sock_acl"] = _set_posix_acl(sock, owner_perm="rw-", named_users=named_sock)
    try:
        st = sock.stat()
        evidence["owner_uid"] = int(st.st_uid)
        evidence["mode"] = oct(st.st_mode & 0o777)
    except OSError:
        pass
    evidence["ok"] = bool(evidence["dir_acl"] and evidence["sock_acl"])
    return evidence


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
    # Mode check before ACL — POSIX ACL may surface the mask in group bits.
    mode = Path(path).stat().st_mode & 0o777
    if mode & 0o177:
        server.close()
        raise SystemExit("propose_sock_insecure_mode")
    acl = apply_propose_sock_acl(path)
    if not acl.get("ok"):
        server.close()
        raise SystemExit("propose_sock_acl_failed")
    # After ACL: still reject world-accessible sockets (other class).
    mode_after = Path(path).stat().st_mode & 0o777
    if mode_after & 0o007:
        server.close()
        raise SystemExit("propose_sock_world_accessible")
    server.listen(32)
    return server


def reject_unauthorized_peer(conn: socket.socket) -> None:
    """Write the denial and leave the socket readable until the peer finishes.

    Closing immediately races a client that has connected but not yet sent.
    The acceptance check requires the exact JSON body. A broken pipe is not
    that rejection.
    """
    try:
        conn.sendall(b'{"error":"peer_unauthorized"}\n')
        conn.shutdown(socket.SHUT_WR)
    except OSError:
        return
    try:
        conn.settimeout(2.0)
        while conn.recv(4096):
            pass
    except OSError:
        pass


def serve_forever(dispatch) -> None:
    path = propose_sock_path()
    server = bind_propose_socket(path)
    print("executor_listening " + path, flush=True)
    while True:
        conn, _addr = server.accept()
        with conn:
            try:
                if not peer_authorized(conn):
                    reject_unauthorized_peer(conn)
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


def resolve_dispatch():
    override = (os.environ.get("INFRAOPS_EXECUTOR_DISPATCH_MODULE") or "").strip()
    name = override or DEFAULT_DISPATCH_MODULE
    mod = importlib.import_module(name)
    fn = getattr(mod, "dispatch", None)
    if not callable(fn):
        raise SystemExit("executor_dispatch_missing")
    return fn


def _default_dispatch(request: dict):
    from resolver.executor_guard import executor_rpc_admitted, executor_rpc_stop_admitted

    op = request.get("_ui") or request.get("op")
    if not executor_rpc_stop_admitted(op):
        return {"error": "emergency_stop_or_quarantine"}
    if not executor_rpc_admitted(op):
        return {"error": "rpc_not_admitted"}
    return resolve_dispatch()(request)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "--check-import-safe":
        _ = propose_sock_path()
        importlib.import_module(DEFAULT_DISPATCH_MODULE)
        print("executor_import_safe_ok", flush=True)
        return 0
    if os.geteuid() != 0 and (os.environ.get("INFRAOPS_ALLOW_NONROOT_EXECUTOR") or "") != "1":
        raise SystemExit("executor_requires_root_or_explicit_nonroot_allow")
    serve_forever(_default_dispatch)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
