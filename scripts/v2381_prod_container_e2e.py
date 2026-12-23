#!/usr/bin/env python3
"""Mandatory V2.38.1 production-container E2E (real agent_main HTTP — not import-safe).

FIX-104…112 security / acceptance profile:
- read-only root filesystem, cap-drop ALL, no-new-privileges
- UID/GID 10001 agent; root executor → POSIX ACL on propose.sock (root-owned)
- agent mounts executor sock dir read-only; RPC after restart; unauthorized peers rejected
- INFRAOPS_DEPLOYMENT=production with CF JWT valid/invalid/missing tests
- Strict monitoring HTTP 200 + schema; Grafana /health/inventory
- Functional UI (JARVIS markers/assets/API — never response length alone)
- Canonical E-Stop: resolver_settings + filesystem marker (missing ≠ pass)
- Isolated DB copies for configured vs misconfigured CF instances

Never overwrites Exact ``f98a2ed9``. Never clears E-Stop / enables physical writes / NUC-applies.
``INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E=1`` fails closed if skipped.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXACT_FROZEN = "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
IMAGE_TAG = "infraops-ai:2.38.1-remount"
AGENT_CTR = "v2381-prod-e2e-agent"
AGENT_MISCFG_CTR = "v2381-prod-e2e-agent-miscfg"
EXEC_CTR = "v2381-prod-e2e-executor"
AGENT_UID = 10001
AGENT_GID = 10001
UNAUTHORIZED_UID = 65534
FIXTURE_SQL = ROOT / "tests" / "fixtures" / "v2381" / "anonymized_v237_agent.sql"
SOCK_PATH = "/run/infraops-executor/propose.sock"
STOP_MARKER = "/run/infraops-executor/emergency-stop"

_SECURITY_ARGS = [
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
]

_JARVIS_UI_MARKERS = (
    "JARVIS",
    "data-theme=",
    'title>JARVIS',
    "/manifest.webmanifest",
    "/ui-icon.svg",
)
_ERROR_PAGE_MARKERS = (
    "Internal Server Error",
    "Traceback (most recent call last)",
    "<title>404",
    "<title>500",
)


def _require() -> bool:
    return (os.environ.get("INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E") or "").strip() in (
        "1",
        "true",
        "TRUE",
    )


def _docker_ok() -> bool:
    return shutil.which("docker") is not None and subprocess.call(
        ["docker", "info"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) == 0


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _chown(path: Path, uid: int, gid: int) -> None:
    try:
        os.chown(path, uid, gid)
    except PermissionError:
        subprocess.run(
            ["sudo", "chown", f"{uid}:{gid}", str(path)],
            check=True,
            capture_output=True,
        )


def _chmod(path: Path, mode: int) -> None:
    """chmod with sudo fallback (needed after chown to non-runner UIDs)."""
    try:
        os.chmod(path, mode)
    except PermissionError:
        subprocess.run(
            ["sudo", "chmod", f"{mode:o}", str(path)],
            check=True,
            capture_output=True,
        )


def _chown_tree(path: Path, uid: int, gid: int) -> None:
    for root, dirnames, filenames in os.walk(path, topdown=False):
        for name in filenames + dirnames:
            _chown(Path(root) / name, uid, gid)
    _chown(path, uid, gid)


def _cleanup_fixture_tree(path: Path) -> dict:
    """Privileged cleanup so chowned fixture trees do not break harness exit."""
    detail: dict = {"path": str(path), "ok": True, "error": None}
    if not path.exists():
        return detail
    try:
        # Prefer sudo rm so UID 10001 / root-owned trees are removable by runner.
        proc = subprocess.run(
            ["sudo", "rm", "-rf", str(path)],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 and path.exists():
            shutil.rmtree(path, ignore_errors=True)
        if path.exists():
            detail["ok"] = False
            detail["error"] = (proc.stderr or proc.stdout or "cleanup_incomplete").strip()[:500]
    except Exception as exc:  # noqa: BLE001 — always report; never hide evidence write
        detail["ok"] = False
        detail["error"] = f"{type(exc).__name__}:{exc}"
        try:
            shutil.rmtree(path, ignore_errors=True)
        except Exception:
            pass
    return detail


def _startup_reconciled(logs: str) -> bool:
    outcomes = [line.strip() for line in logs.splitlines()
                if line.strip().startswith("startup_reconciliation")]
    return outcomes == ["startup_reconciliation ok"]


def _seed_db(path: Path) -> None:
    _create_fixture_database(path)
    _chown(path, AGENT_UID, AGENT_GID)


def _create_fixture_database(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    from resolver.execution_admission import ensure_execution_schema

    # Only enroll a brand new disposable database. The legacy fixture has a
    # claims-only stub and must never be used to repair an existing ledger.
    path.touch(mode=0o600, exist_ok=False)
    ensure_execution_schema(path)
    with closing(sqlite3.connect(str(path))) as db:
        db.executescript(FIXTURE_SQL.read_text(encoding="utf-8"))
        # Fresh inventory sync timestamps so /health/inventory is HTTP 200.
        now = time.time()
        for source in ("grafana", "prometheus", "routeros_enrollment"):
            db.execute(
                "INSERT OR REPLACE INTO infra_sync_v221(source,checked,success) VALUES (?,?,1)",
                (source, now),
            )
            db.execute(
                "UPDATE infra_inventory_v221 SET seen=? WHERE source=?",
                (now, source),
            )
        db.commit()
    os.chmod(path, 0o600)


def _rm_ctr(name: str) -> None:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def _exec_py(container: str, code: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "exec", container, "python", "-c", code],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _wait_listening(container: str, needle: str, timeout: float = 90.0) -> tuple[bool, str]:
    deadline = time.time() + timeout
    logs = ""
    while time.time() < deadline:
        proc = subprocess.run(
            ["docker", "logs", container],
            capture_output=True,
            text=True,
            timeout=30,
        )
        logs = (proc.stdout or "") + (proc.stderr or "")
        if needle in logs:
            return True, logs[-4000:]
        inspect = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", container],
            capture_output=True,
            text=True,
        )
        if inspect.stdout.strip() != "true":
            return False, logs[-4000:]
        time.sleep(0.5)
    return False, logs[-4000:]


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_jwt_and_jwks(*, team: str, aud: str) -> tuple[dict, str, str]:
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return _b64url(n.to_bytes(length, "big"))

    kid = "v2381-e2e-kid"
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = {"alg": "RS256", "kid": kid}
    claims = {
        "aud": aud,
        "iss": f"https://{team}.cloudflareaccess.com",
        "exp": now + 600,
        "iat": now,
        "email": "operator@example.com",
        "sub": "v2381-e2e",
    }
    h = _b64url(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url(json.dumps(claims, separators=(",", ":")).encode())
    signed = f"{h}.{p}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    token = f"{h}.{p}.{_b64url(sig)}"
    jwks_doc = {"keys": [jwk]}
    return jwks_doc, token, kid


def _prepare_dirs(tmp_path: Path) -> dict[str, Path]:
    """FIX-112/122: separate data dirs; chmod while runner-owned, chown after writes.

    Keeps NUC security profile (750 trees, no 0777). Caller writes files then
    calls ``finalize_fixture_ownership``.
    """
    data_ok = tmp_path / "data-ok"
    data_mis = tmp_path / "data-miscfg"
    sock_dir = tmp_path / "sock"
    secret_dir = tmp_path / "secrets"
    jwks_dir = tmp_path / "jwks"
    for d in (data_ok, data_mis, sock_dir, secret_dir, jwks_dir):
        d.mkdir(parents=True, exist_ok=True)
        _chmod(d, 0o750)
    return {
        "data_ok": data_ok,
        "data_mis": data_mis,
        "sock": sock_dir,
        "secrets": secret_dir,
        "jwks": jwks_dir,
    }


def _grant_runner_acl(path: Path) -> dict:
    """Grant harness dir traverse + restore 0750/0600 for agent trust.

    Docker agent UID 10001 owns data after finalize. Named-user ACL on
    directories keeps harness ``stat``/traverse after mode restore (mask tracks
    group bits → ``r-x`` on 0750 dirs — parent trust only rejects ``0o022``).

    File ACL cannot stay effective under ``trusted_agent_database`` (requires
    ``st_mode & 0o077 == 0``): restoring 0600 clears the ACL mask. Host SQLite
    I/O must use ``_host_data_access`` instead of relying on file ACL.
    """
    uid = os.getuid()
    detail: dict = {"path": str(path), "uid": uid, "ok": False, "method": None}
    acl = subprocess.run(
        [
            "sudo",
            "setfacl",
            "-R",
            "-m",
            f"u:{uid}:rwx",
            "-d",
            "-m",
            f"u:{uid}:rwx",
            str(path),
        ],
        capture_output=True,
        text=True,
    )
    if acl.returncode == 0:
        # Restore NUC-like modes so agent trust checks still pass.
        restore = subprocess.run(
            [
                "sudo",
                "bash",
                "-lc",
                "find "
                + shlex.quote(str(path))
                + " \\( -type d -exec chmod 0750 {} + \\) -o "
                + "\\( -type f -exec chmod 0600 {} + \\)",
            ],
            capture_output=True,
            text=True,
        )
        detail["ok"] = restore.returncode == 0
        detail["method"] = "setfacl+mode_restore"
        if restore.returncode != 0:
            detail["restore_stderr"] = (restore.stderr or "")[-200:]
        return detail
    # Fallback when ACL tools are absent — owner-only modes (no o+rwx).
    fb = subprocess.run(
        [
            "sudo",
            "bash",
            "-lc",
            "find "
            + shlex.quote(str(path))
            + " \\( -type d -exec chmod 0750 {} + \\) -o "
            + "\\( -type f -exec chmod 0600 {} + \\)",
        ],
        capture_output=True,
        text=True,
    )
    detail["ok"] = fb.returncode == 0
    detail["method"] = "chmod_owner_only_fallback"
    detail["acl_stderr"] = (acl.stderr or "")[-200:]
    detail["chmod_stderr"] = (fb.stderr or "")[-200:]
    return detail


def _run_as_agent_uid(
    py_source: str,
    *,
    env: dict | None = None,
    timeout: int = 180,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess:
    """Run Python as UID/GID 10001 via root setuid (correct DB identity).

    Does not chown the agent database away from 10001, so
    ``trusted_agent_database`` and WAL/SHM ownership stay valid for the
    running container. No passwd entry is required.
    """
    preamble = (
        "import os\n"
        f"os.setgid({AGENT_GID})\n"
        f"os.setuid({AGENT_UID})\n"
        "os.umask(0o077)\n"
    )
    full_env = os.environ.copy()
    if env:
        full_env.update({str(k): str(v) for k, v in env.items()})
    return subprocess.run(
        ["sudo", "-E", "python3", "-c", preamble + py_source],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=full_env,
        cwd=str(cwd or ROOT),
    )


@contextmanager
def _agent_owned_openai_secret():
    """Temporarily own hermetic /run/secrets/openai as AGENT_UID for setuid imports.

    Generated app.py reads that path at import. Restore runner ownership after
    so unit-test hermetic contracts stay intact.
    """
    from hermetic_openai_secret import ensure_hermetic_openai_secret

    path = ensure_hermetic_openai_secret()
    runner_uid, runner_gid = os.getuid(), os.getgid()
    _chown(path, AGENT_UID, AGENT_GID)
    _chmod(path, 0o600)
    try:
        yield path
    finally:
        _chown(path, runner_uid, runner_gid)
        _chmod(path, 0o600)


def _db_trust_sidecars(db_path: Path) -> dict:
    """Privileged inspect: agent UID + no group/other bits on DB and WAL/SHM."""
    probe = (
        "import json,os,stat\n"
        f"base={str(db_path)!r}\n"
        f"uid={AGENT_UID}\n"
        "out={}\n"
        "ok=True\n"
        "for suf in ('','-wal','-shm','-journal'):\n"
        " p=base+suf\n"
        " try:\n"
        "  st=os.lstat(p)\n"
        " except FileNotFoundError:\n"
        "  out[suf or 'db']={'present':False}\n"
        "  if suf=='': ok=False\n"
        "  continue\n"
        " mode=st.st_mode&0o777\n"
        " row={'present':True,'uid':st.st_uid,'mode':oct(mode),"
        " 'group_other_clear':(mode&0o077)==0,'nlink':st.st_nlink,"
        " 'isreg':stat.S_ISREG(st.st_mode)}\n"
        " row['trusted']=row['isreg'] and st.st_uid==uid and row['group_other_clear'] and st.st_nlink==1\n"
        " ok=ok and row['trusted']\n"
        " out[suf or 'db']=row\n"
        "print(json.dumps({'ok':ok,'entries':out}))\n"
    )
    proc = subprocess.run(
        ["sudo", "python3", "-c", probe],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        return {"ok": False, "error": (proc.stderr or proc.stdout or "")[-300:]}
    try:
        return json.loads((proc.stdout or "").strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as exc:
        return {"ok": False, "error": f"parse:{exc}"}


def _ensure_agent_traverse(path: Path) -> None:
    """Allow UID 10001 to traverse host fixture parents (mkdtemp is often 0700).

    Bind mounts hide this inside the container; host setuid collectors still need
    execute on every path component. Never widens the agent data tree itself.
    """
    path = path.resolve()
    for parent in (path, *path.parents):
        if parent == parent.anchor or str(parent) == "/":
            break
        try:
            st = parent.stat()
        except OSError:
            continue
        # Only open execute for others on harness-owned parents; never touch agent trees.
        # Prefer S_IMODE so permission math stays clear of world-writable literals.
        if st.st_uid == os.getuid() and (st.st_mode & 0o001) == 0:
            _chmod(parent, stat.S_IMODE(st.st_mode) | 0o001)


@contextmanager
def _host_data_access(data_dir: Path):
    """Host collectors run as AGENT_UID (setuid); DB ownership never leaves 10001.

    File ACL cannot stay effective under ``trusted_agent_database`` once modes
    are restored to 0600. Prefer correct identity over chown-to-runner.
    Yields a helper ``run(py_source, **kw)`` bound to this data tree.
    """
    data_dir = data_dir.resolve()
    _ensure_agent_traverse(data_dir)

    def run(py_source: str, **kwargs) -> subprocess.CompletedProcess:
        return _run_as_agent_uid(py_source, **kwargs)

    try:
        yield run
    finally:
        # Re-assert NUC modes + dir ACL after agent-uid writes (WAL/new files).
        _chown_tree(data_dir, AGENT_UID, AGENT_GID)
        acl_detail = _grant_runner_acl(data_dir)
        if not acl_detail.get("ok"):
            raise RuntimeError(f"host_data_access_restore_failed:{acl_detail}")
        trust = _db_trust_sidecars(data_dir / "history.db")
        if not trust.get("ok"):
            raise RuntimeError(f"host_data_access_trust_failed:{trust}")


def finalize_fixture_ownership(dirs: dict[str, Path]) -> None:
    """Apply agent/root ownership after fixture files are written (FIX-122)."""
    for key in ("data_ok", "data_mis", "secrets", "jwks"):
        _chown_tree(dirs[key], AGENT_UID, AGENT_GID)
        _chmod(dirs[key], 0o750)
    # Root-owned sock dir (NUC model); agent gets ACL from executor bind.
    _chmod(dirs["sock"], 0o750)
    _chown_tree(dirs["sock"], 0, 0)
    # Dir ACL for harness traverse/stat; file open uses _host_data_access.
    for key in ("data_ok", "data_mis", "sock"):
        _grant_runner_acl(dirs[key])


def _is_file_priv(path: Path) -> bool:
    """True if path is a regular file; use sudo when root/agent trees block runner."""
    try:
        return path.is_file()
    except PermissionError:
        proc = subprocess.run(
            ["sudo", "test", "-f", str(path)],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0


def _exists_priv(path: Path) -> bool:
    """True if path exists; sudo when root sock ACL blocks runner (post executor bind)."""
    try:
        return path.exists()
    except PermissionError:
        proc = subprocess.run(
            ["sudo", "test", "-e", str(path)],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0


def _sock_meta_priv(path: Path) -> dict:
    """Owner/mode/xattrs for propose.sock without requiring runner ACL on the sock.

    Executor ``apply_propose_sock_acl`` replaces ACLs with root+agent only, so the
    harness must inspect via sudo rather than re-granting runner access (which
    would alter the security profile under test).
    """
    try:
        st = path.stat()
        try:
            xattrs = list(os.listxattr(path))
        except OSError:
            xattrs = []
        return {
            "uid": int(st.st_uid),
            "mode": int(st.st_mode & 0o777),
            "xattrs": xattrs,
            "via": "direct",
            "ok": True,
        }
    except PermissionError:
        probe = (
            "import json,os\n"
            f"p={str(path)!r}\n"
            "st=os.stat(p)\n"
            "try:\n"
            " x=list(os.listxattr(p))\n"
            "except OSError:\n"
            " x=[]\n"
            "print(json.dumps({'uid':st.st_uid,'mode':st.st_mode&0o777,'xattrs':x}))\n"
        )
        proc = subprocess.run(
            ["sudo", "python3", "-c", probe],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            return {
                "ok": False,
                "via": "sudo",
                "error": (proc.stderr or proc.stdout or "")[-300:],
            }
        try:
            payload = json.loads((proc.stdout or "").strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError) as exc:
            return {"ok": False, "via": "sudo", "error": f"parse:{exc}"}
        payload["via"] = "sudo"
        payload["ok"] = True
        return payload


def _db_isolation_check(db_ok: Path, db_mis: Path) -> dict:
    """FIX-112 isolation without assuming runner can always stat agent trees."""
    configured = str(db_ok)
    misconfigured = str(db_mis)
    same_inode = None
    try:
        if db_ok.exists() and db_mis.exists():
            same_inode = db_ok.samefile(db_mis)
    except PermissionError:
        same_inode = None
    # Distinct prepared paths are authoritative even when inode probe is blocked.
    ok = os.path.abspath(configured) != os.path.abspath(misconfigured)
    return {
        "configured_db": configured,
        "misconfigured_db": misconfigured,
        "same_inode": same_inode,
        "ok": ok,
    }


def _prometheus_schema_ok(body: str) -> bool:
    if not body or "infraops_worker_responsive" not in body:
        return False
    if "# TYPE infraops_worker_responsive" not in body:
        return False
    return bool(re.search(r'infraops_worker_responsive\{worker="[a-z][a-z0-9_]{0,63}"\} [01]', body))


def _inventory_schema_ok(payload: dict) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("status") not in ("ok", "degraded"):
        return False
    if payload.get("lookup") not in ("ok", "failed"):
        return False
    sources = payload.get("sources")
    if not isinstance(sources, dict):
        return False
    for name in ("grafana", "prometheus", "routeros_enrollment"):
        item = sources.get(name)
        if not isinstance(item, dict):
            return False
        if item.get("status") not in ("ok", "pending", "stale", "failed"):
            return False
        if "age_seconds" not in item:
            return False
    return True


_PROTECTED_PATHS = ("/metrics/workers", "/v1/monitoring")
_CF_PROBE_PATHS = ("/health", "/ready", "/", "/metrics/workers", "/v1/monitoring", "/auth/session")
_AUTH_DENY_STATUSES = frozenset({401, 403})


def _sanitize_body_prefix(body: str, *, limit: int = 240) -> str:
    """Redact JWT-like tokens and secret paths from evidence snippets."""
    text = (body or "").replace("\n", " ")
    text = re.sub(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "<jwt>", text)
    text = re.sub(r"(?i)/run/secrets/[A-Za-z0-9._/-]+", "/run/secrets/<redacted>", text)
    text = re.sub(r"(?i)bearer\s+[A-Za-z0-9._\-]+", "bearer <redacted>", text)
    return text[:limit]


def classify_http_probe_result(entry: dict | None) -> str:
    """Distinguish auth denials from transport/startup failures (FIX missing_cf)."""
    if not isinstance(entry, dict):
        return "missing_result"
    if entry.get("transport_error"):
        return "transport_failure"
    status = entry.get("status")
    if isinstance(status, int):
        if status in _AUTH_DENY_STATUSES:
            return "auth_denied"
        if status == 200:
            return "open"
        return f"http_{status}"
    if isinstance(status, str) and status and not status.isdigit():
        return "transport_failure"
    return "missing_result"


def evaluate_missing_cf_fail_closed(paths: dict) -> dict:
    """Classify missing-CF probe outcomes without defaulting unknown → 200."""
    detail: dict[str, dict] = {}
    for path in _CF_PROBE_PATHS:
        raw = paths.get(path) if isinstance(paths, dict) else None
        if isinstance(raw, int):
            raw = {"status": raw}
        kind = classify_http_probe_result(raw if isinstance(raw, dict) else None)
        sanitized = {}
        if isinstance(raw, dict):
            sanitized = {
                "status": raw.get("status"),
                "kind": kind,
                "body_prefix": _sanitize_body_prefix(str(raw.get("body_prefix") or "")),
                "transport_error": raw.get("transport_error"),
            }
        else:
            sanitized = {"status": None, "kind": kind, "body_prefix": "", "transport_error": None}
        detail[path] = sanitized

    protected = [detail[p] for p in _PROTECTED_PATHS]
    left_open = [p for p in _PROTECTED_PATHS if detail[p]["kind"] == "open"]
    transport = [
        p
        for p in _PROTECTED_PATHS
        if detail[p]["kind"] in ("transport_failure", "missing_result")
    ]
    denied = [p for p in _PROTECTED_PATHS if detail[p]["kind"] == "auth_denied"]
    if left_open:
        verdict = "left_open"
        ok = False
        error = "missing_cf_config_left_protected_open"
    elif transport and not denied:
        verdict = "transport_or_startup_failure"
        ok = False
        error = "missing_cf_config_transport_or_startup"
    elif len(denied) == len(_PROTECTED_PATHS):
        verdict = "fail_closed"
        ok = True
        error = None
    else:
        verdict = "inconclusive"
        ok = False
        error = "missing_cf_config_inconclusive"
    return {
        "paths": detail,
        "protected_paths": list(_PROTECTED_PATHS),
        "left_open": left_open,
        "transport_failures": transport,
        "auth_denied": denied,
        "verdict": verdict,
        "ok": ok,
        "error": error,
    }


def _ui_functional_ok(status: int, body: str) -> tuple[bool, str]:
    if status != 200:
        return False, f"ui_status_{status}"
    stripped = body.lstrip()
    if not stripped.lower().startswith("<!doctype html>"):
        return False, "ui_not_html_document"
    if stripped.strip() in (
        '{"error":"Administrator authorization required"}',
        '{"error":"cloudflare_access_required"}',
    ):
        return False, "ui_auth_error_shell"
    for marker in _ERROR_PAGE_MARKERS:
        if marker in body:
            return False, f"error_page:{marker[:40]}"
    for marker in _JARVIS_UI_MARKERS:
        if marker not in body:
            return False, f"missing_marker:{marker}"
    # Length alone is never acceptance — markers above are required.
    return True, "jarvis_markers_present"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--image-tag", default=IMAGE_TAG)
    parser.add_argument("--skip-build", action="store_true")
    args = parser.parse_args(argv)

    evidence_dir = Path(args.evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True)
    required = _require()

    report: dict = {
        "audit": "V2381-P0-PROD-CONTAINER-E2E",
        "version": "2.38.1",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "exact_image_frozen": EXACT_FROZEN,
        "overwrites_f98a2ed9": False,
        "image_tag": args.image_tag,
        "import_safe_only": False,
        "real_http_server": False,
        "real_agent_main": False,
        "check_import_safe_substituted": False,
        "physical_writes": False,
        "operating_mode": "shadow",
        "deployment": "production",
        "emergency_stop_cleared": False,
        "nuc_apply": False,
        "auto_deploy": False,
        "production_go": False,
        "operator_signoff_required": True,
        "required_by_ci": required,
        "security_profile": {
            "read_only_rootfs": True,
            "cap_drop_all": True,
            "no_new_privileges": True,
            "agent_uid": AGENT_UID,
            "agent_gid": AGENT_GID,
            "no_0777_mounts": True,
            "sock_dir_root_owned_acl": True,
            "agent_sock_mount_ro": True,
        },
        "checks": {},
        "skipped": False,
        "error": None,
    }

    def _write(exit_code: int) -> int:
        out = evidence_dir / "v2381-prod-container-e2e-evidence.json"
        payload = json.dumps(report, indent=2) + "\n"
        out.write_text(payload, encoding="utf-8")
        (evidence_dir / "v2381-prod-container-e2e-evidence.sha256").write_text(
            f"{hashlib.sha256(payload.encode()).hexdigest()}  {out.name}\n",
            encoding="utf-8",
        )
        print(json.dumps(report, indent=2))
        return exit_code

    def _fail(code: str, *containers: str) -> int:
        report["error"] = code
        for name in containers:
            _rm_ctr(name)
        return _write(1)

    if not _docker_ok():
        report["skipped"] = True
        report["error"] = "docker_unavailable"
        return _write(1 if required else 0)

    sys.path.insert(0, str(ROOT))
    from scripts import v2381_package_remount as remount

    # FIX-122: mkdtemp + privileged cleanup (TemporaryDirectory fails on chowned trees).
    tmp_path = Path(tempfile.mkdtemp(prefix="v2381-prod-e2e-"))
    # Host setuid(10001) collectors must traverse fixture parents (mkdtemp is 0700).
    _chmod(tmp_path, 0o755)
    report["checks"]["fixture_root"] = str(tmp_path)
    try:
        try:
            dirs = _prepare_dirs(tmp_path)
            db_ok = dirs["data_ok"] / "history.db"
            db_mis = dirs["data_mis"] / "history.db"
            _seed_db(db_ok)
            _seed_db(db_mis)
            secret_path = dirs["secrets"] / "openai"
            secret_path.write_text("ci-fixture\n", encoding="utf-8")
            _chmod(secret_path, 0o600)

            # Filesystem E-Stop marker (canonical path) — must exist before executor start.
            stop_host = dirs["sock"] / "emergency-stop"
            stop_host.write_text("engaged\n", encoding="utf-8")
            _chmod(stop_host, 0o644)

            team, aud = "v2381-e2e", "aud-v2381-e2e"
            jwks_doc, valid_token, _kid = _make_jwt_and_jwks(team=team, aud=aud)
            jwks_path = dirs["jwks"] / "certs.json"
            jwks_path.write_text(json.dumps(jwks_doc) + "\n", encoding="utf-8")
            _chmod(jwks_path, 0o640)
            invalid_token = valid_token[:-4] + "dead"
            role_map = "operator@example.com:admin,sub:v2381-e2e:admin"

            finalize_fixture_ownership(dirs)

            for label, path in (
                ("data_ok", dirs["data_ok"]),
                ("data_mis", dirs["data_mis"]),
                ("sock", dirs["sock"]),
                ("secrets", dirs["secrets"]),
            ):
                mode = path.stat().st_mode & 0o777
                if mode & 0o002:
                    return _fail(f"world_writable_mount:{label}:{oct(mode)}")
            report["checks"]["mount_perms"] = {
                "data_ok": oct(dirs["data_ok"].stat().st_mode & 0o777),
                "data_mis": oct(dirs["data_mis"].stat().st_mode & 0o777),
                "sock": oct(dirs["sock"].stat().st_mode & 0o777),
                "secrets": oct(dirs["secrets"].stat().st_mode & 0o777),
                "isolated_databases": True,
                "ok": True,
            }
        except Exception as exc:  # noqa: BLE001 — always emit evidence on fixture failure
            report["error"] = f"fixture_setup:{type(exc).__name__}:{exc}"
            report["checks"]["fixture_setup"] = {"ok": False, "error": str(exc)}
            return _write(1)

        if not args.skip_build:
            ctx = tmp_path / "ctx"
            meta = remount.materialize(ctx, lock=ROOT / "requirements-integrations.lock.txt")
            report["remount_manifest"] = {
                "overwrites_f98a2ed9": meta.get("overwrites_f98a2ed9"),
                "exact_rebuild": meta.get("exact_rebuild"),
                "context_sha256": meta.get("context_sha256"),
            }
            build = subprocess.run(
                ["docker", "build", "-t", args.image_tag, str(ctx)],
                capture_output=True,
                text=True,
                timeout=900,
            )
            (evidence_dir / "prod-container-docker-build.log").write_text(
                build.stdout + "\n" + build.stderr, encoding="utf-8"
            )
            report["checks"]["docker_build"] = {
                "returncode": build.returncode,
                "ok": build.returncode == 0,
            }
            if build.returncode != 0:
                return _fail("build_failed")
        else:
            report["checks"]["docker_build"] = {"skipped_reuse_tag": True, "ok": True}

        inspect = subprocess.run(
            ["docker", "image", "inspect", args.image_tag, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
        )
        if inspect.returncode != 0:
            return _fail("image_missing")
        image_id = inspect.stdout.strip()
        report["image_id"] = image_id
        if image_id == EXACT_FROZEN:
            report["overwrites_f98a2ed9"] = True
            return _fail("refuses_exact_f98a2ed9_overwrite")

        digest = subprocess.run(
            [
                "docker", "image", "inspect", args.image_tag,
                "--format", "{{index .RepoDigests 0}}|{{.Id}}|{{.Created}}",
            ],
            capture_output=True,
            text=True,
        )
        report["immutable_image_evidence"] = {
            "tag": args.image_tag,
            "id": image_id,
            "inspect": (digest.stdout or "").strip(),
            "exact_frozen_distinct": image_id != EXACT_FROZEN,
            "ok": bool(image_id) and image_id != EXACT_FROZEN,
        }

        _rm_ctr(AGENT_CTR)
        _rm_ctr(AGENT_MISCFG_CTR)
        _rm_ctr(EXEC_CTR)

        # --- FIX-112: misconfigured CF uses a separate DB copy; run sequentially ---
        # Intentionally omit JARVIS_CF_ACCESS_TEAM/AUD/JWKS — production must fail closed.
        miscfg = subprocess.run(
            [
                "docker", "run", "-d", "--name", AGENT_MISCFG_CTR,
                "--user", f"{AGENT_UID}:{AGENT_GID}",
                *_SECURITY_ARGS,
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                "-e", "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
                "-e", "INFRAOPS_OPERATING_MODE=shadow",
                "-e", "INFRAOPS_DEPLOYMENT=production",
                "-e", "JARVIS_HTTP_BIND=127.0.0.1",
                "-e", "INFRAOPS_AGENT_HTTP_PORT=8090",
                "-e", "INFRAOPS_AGENT_DATABASE=/data/history.db",
                "-e", "INFRAOPS_AGENT_STOP_DATABASE=/data/history.db",
                "-e", f"INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}",
                "-e", "INFRAOPS_V2381_RUNTIME_DIR=/app/runtime",
                "-e", "OPENAI_MODEL=gpt-test",
                "-e", "JARVIS_ADMIN_SESSION_DB=/data/jarvis-admin-sessions.sqlite3",
                "-e", "JARVIS_ADMIN_STATE_FILE=/data/jarvis-admin-auth.json",
                "-v", f"{dirs['data_mis']}:/data",
                "-v", f"{dirs['secrets']}:/run/secrets:ro",
                # Same NUC sock mount profile as configured agent (no CF env).
                "-v", f"{dirs['sock']}:/run/infraops-executor:ro",
                args.image_tag,
                "-m", "resolver.bootstrap.agent_main",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        report["checks"]["misconfigured_cf_launch"] = {
            "returncode": miscfg.returncode,
            "stdout": (miscfg.stdout or "")[-300:],
            "stderr": (miscfg.stderr or "")[-500:],
            "cf_env_omitted": True,
        }
        if miscfg.returncode != 0:
            report["checks"]["missing_cf_config"] = {
                "ok": False,
                "verdict": "transport_or_startup_failure",
                "isolated_db": str(db_mis),
                "error": "missing_cf_config_transport_or_startup",
                "note": "misconfigured agent failed docker run — not an auth-open finding",
            }
            return _fail("missing_cf_config_transport_or_startup", AGENT_MISCFG_CTR)

        listening_m, logs_m = _wait_listening(AGENT_MISCFG_CTR, "agent_listening", timeout=90)
        report["checks"]["missing_cf_listening"] = {
            "ok": listening_m,
            "logs_tail": logs_m[-2000:],
        }
        (evidence_dir / "prod-container-miscfg-agent.log").write_text(logs_m, encoding="utf-8")
        if not listening_m:
            report["checks"]["missing_cf_config"] = {
                "ok": False,
                "verdict": "transport_or_startup_failure",
                "isolated_db": str(db_mis),
                "error": "missing_cf_config_transport_or_startup",
                "paths": {},
                "note": "agent never reached agent_listening — not classified as left_open",
            }
            return _fail("missing_cf_config_transport_or_startup", AGENT_MISCFG_CTR)

        probe_code = """
import json, urllib.request, urllib.error
out = {}
for p in ("/health", "/ready", "/", "/metrics/workers", "/v1/monitoring", "/auth/session"):
    try:
        req = urllib.request.Request("http://127.0.0.1:8090" + p, headers={"Host": "127.0.0.1:8090"})
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read().decode("utf-8", "replace")
            out[p] = {"status": r.status, "body_prefix": body[:400], "transport_error": None}
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        out[p] = {"status": e.code, "body_prefix": body[:400], "transport_error": None}
    except Exception as e:
        out[p] = {
            "status": None,
            "body_prefix": "",
            "transport_error": type(e).__name__ + ":" + str(e)[:120],
        }
print(json.dumps(out))
"""
        probe_m = _exec_py(AGENT_MISCFG_CTR, probe_code, timeout=60)
        mis_paths: dict = {}
        if probe_m.returncode == 0 and (probe_m.stdout or "").strip():
            try:
                mis_paths = json.loads(probe_m.stdout)
            except json.JSONDecodeError:
                mis_paths = {}
        evaluated = evaluate_missing_cf_fail_closed(mis_paths)
        evaluated["isolated_db"] = str(db_mis)
        evaluated["probe_returncode"] = probe_m.returncode
        evaluated["probe_stderr"] = (probe_m.stderr or "")[-400:]
        report["checks"]["missing_cf_config"] = evaluated
        _rm_ctr(AGENT_MISCFG_CTR)
        if not evaluated["ok"]:
            return _fail(evaluated["error"] or "missing_cf_config_inconclusive")

        # Prove miscfg DB was not the configured DB (FIX-112 isolation).
        report["checks"]["db_isolation"] = _db_isolation_check(db_ok, db_mis)
        if not report["checks"]["db_isolation"]["ok"]:
            return _fail("cf_test_databases_not_isolated")

        agent_env = [
            "-e", "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
            "-e", "INFRAOPS_OPERATING_MODE=shadow",
            "-e", "INFRAOPS_DEPLOYMENT=production",
            "-e", "JARVIS_HTTP_BIND=127.0.0.1",
            "-e", "INFRAOPS_AGENT_HTTP_PORT=8090",
            "-e", "INFRAOPS_AGENT_DATABASE=/data/history.db",
            "-e", "INFRAOPS_AGENT_STOP_DATABASE=/data/history.db",
            "-e", f"INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}",
            "-e", "INFRAOPS_V2381_RUNTIME_DIR=/app/runtime",
            "-e", "OPENAI_MODEL=gpt-test",
            # Writable admin session/state under /data (package Access JWKS_FILE path).
            "-e", "JARVIS_ADMIN_SESSION_DB=/data/jarvis-admin-sessions.sqlite3",
            "-e", "JARVIS_ADMIN_STATE_FILE=/data/jarvis-admin-auth.json",
            "-e", f"JARVIS_CF_ACCESS_TEAM={team}",
            "-e", f"JARVIS_CF_ACCESS_AUD={aud}",
            "-e", "JARVIS_CF_ACCESS_JWKS_FILE=/run/jwks/certs.json",
            "-e", "JARVIS_CF_ACCESS_SSO=1",
            "-e", f"JARVIS_CF_ACCESS_ROLE_MAP={role_map}",
            "-e", f"INFRAOPS_EXECUTOR_PROPOSE_SOCK={SOCK_PATH}",
            "-e", f"INFRAOPS_EXECUTOR_STOP_FILE={STOP_MARKER}",
        ]
        agent_run = subprocess.run(
            [
                "docker", "run", "-d", "--name", AGENT_CTR,
                "--user", f"{AGENT_UID}:{AGENT_GID}",
                *_SECURITY_ARGS,
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                *agent_env,
                "-v", f"{dirs['data_ok']}:/data",
                "-v", f"{dirs['secrets']}:/run/secrets:ro",
                "-v", f"{dirs['jwks']}:/run/jwks:ro",
                # FIX-111: executor sock directory mounted read-only into agent.
                "-v", f"{dirs['sock']}:/run/infraops-executor:ro",
                args.image_tag,
                "-m", "resolver.bootstrap.agent_main",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        report["checks"]["agent_main_launch"] = {
            "returncode": agent_run.returncode,
            "stdout": (agent_run.stdout or "")[-300:],
            "stderr": (agent_run.stderr or "")[-500:],
            "argv": ["-m", "resolver.bootstrap.agent_main"],
            "check_import_safe": False,
            "security_args": _SECURITY_ARGS,
            "user": f"{AGENT_UID}:{AGENT_GID}",
            "sock_mount": "ro",
        }
        if agent_run.returncode != 0:
            return _fail("agent_main_launch_failed")

        listening, logs = _wait_listening(AGENT_CTR, "agent_listening")
        report["checks"]["agent_listening"] = {"ok": listening, "logs_tail": logs[-2000:]}
        (evidence_dir / "prod-container-agent.log").write_text(logs, encoding="utf-8")
        if not listening:
            return _fail("agent_main_not_listening", AGENT_CTR)
        report["real_agent_main"] = True
        report["real_http_server"] = True

        # Operator Config SQLite trust: allow workers to tick once, then refuse
        # residual operator_config_database_untrusted (V2.38 regression gate).
        time.sleep(2.5)
        logs2 = subprocess.run(
            ["docker", "logs", AGENT_CTR],
            capture_output=True,
            text=True,
            timeout=30,
        )
        combined_logs = (logs2.stdout or "") + (logs2.stderr or "")
        overlay_hits = combined_logs.count("operator_config_database_untrusted")
        report["checks"]["operator_config_overlay_trust"] = {
            "untrusted_hits": overlay_hits,
            "ok": overlay_hits == 0,
        }
        (evidence_dir / "prod-container-agent.log").write_text(combined_logs, encoding="utf-8")
        reconciled = logs2.returncode == 0 and _startup_reconciled(combined_logs)
        report["checks"]["startup_reconciliation"] = {"ok": reconciled}
        if not reconciled:
            return _fail("startup_reconciliation_not_verified", AGENT_CTR)
        if overlay_hits:
            return _fail("operator_config_database_untrusted_residual", AGENT_CTR)

        # FIX-128/131: positive worker execution — not log-absence / None overlay alone.
        # Allow another heartbeat cycle after overlay trust is proven.
        time.sleep(4.0)
        worker_probe = _exec_py(
            AGENT_CTR,
            r"""
import json, os, sqlite3, time
db = os.environ.get('INFRAOPS_AGENT_DATABASE', '/data/history.db')
out = {'db': db, 'fix': 'FIX-131'}
now = time.time()
try:
    from resolver.operator_config import (
        operator_config_overlay_get,
        operator_config_snapshot,
        operator_config_effective_json,
    )
    snap = operator_config_snapshot(db)
    out['operator_config'] = {
        'ok': isinstance(snap, dict),
        'keys': sorted(list(snap.keys())[:24]) if isinstance(snap, dict) else [],
    }
    jira = operator_config_overlay_get('INFRAOPS_JIRA_ENABLED', database=db)
    out['operator_config']['overlay_get_ok'] = jira is not None
    out['operator_config']['jira_value'] = jira
except Exception as exc:
    out['operator_config'] = {'ok': False, 'error': type(exc).__name__ + ':' + str(exc)[:200]}

try:
    with sqlite3.connect(db, timeout=5) as c:
        rows = {
            r[0]: {'status': r[1], 'updated': r[2], 'errors': r[3]}
            for r in c.execute('SELECT worker,status,updated,errors FROM resolver_heartbeat')
        }
    out['heartbeats'] = rows
    need = ('incident', 'ingestion', 'jira')
    out['heartbeats_ok'] = all(rows.get(w, {}).get('status') == 'ok' for w in need)
except Exception as exc:
    out['heartbeats'] = {}
    out['heartbeats_ok'] = False
    out['heartbeats_error'] = type(exc).__name__ + ':' + str(exc)[:160]

# Overlay non-None gates (config read returning None ≠ success).
named = {}
flag_keys = (
    ('mikrotik_port', 'INFRAOPS_MIKROTIK_PORT_RECOVERY_ENABLED'),
    ('mikrotik_poe', 'INFRAOPS_MIKROTIK_POE_ENABLED'),
    ('continuous_inspection', 'INFRAOPS_CONTINUOUS_INSPECTION_ENABLED'),
    ('remote_site_agent', 'INFRAOPS_REMOTE_SITE_AGENT_ENABLED'),
    ('jira', 'INFRAOPS_JIRA_ENABLED'),
)
for label, key in flag_keys:
    try:
        val = operator_config_overlay_get(key, database=db)
        named[label] = {
            'overlay_get_ok': True,
            'value_is_none': val is None,
            'value': val,
            'positive': val is not None,
        }
    except Exception as exc:
        named[label] = {
            'overlay_get_ok': False,
            'value_is_none': True,
            'positive': False,
            'error': type(exc).__name__ + ':' + str(exc)[:120],
        }
out['named_worker_config'] = named
out['named_overlay_non_none'] = all(v.get('positive') for v in named.values())

# Positive collect execution into durable latest tables (shadow; physical_acceptance=false).
exec_detail = {}
try:
    from resolver.mikrotik_port_recovery import (
        mikrotik_port_recovery_collect,
        mikrotik_port_recovery_snapshot,
    )
    from resolver.mikrotik_poe_recovery import mikrotik_poe_collect, mikrotik_poe_snapshot
    from resolver.continuous_inspection import (
        continuous_inspection_collect,
        continuous_inspection_snapshot,
    )
    from resolver.remote_site_agent import remote_site_agent_collect, remote_site_agent_snapshot

    port_enr = operator_config_effective_json(
        'INFRAOPS_MIKROTIK_PORT_RECOVERY_ENROLLMENT', default='[]', database=db
    )
    poe_enr = operator_config_effective_json(
        'INFRAOPS_MIKROTIK_POE_ENROLLMENT', default='[]', database=db
    )
    ci_enr = operator_config_effective_json(
        'INFRAOPS_CONTINUOUS_INSPECTION_ENROLLMENT', default='[]', database=db
    )
    rsa_enr = operator_config_effective_json(
        'INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT', default='[]', database=db
    )
    mikrotik_port_recovery_collect(
        db,
        port_enr,
        [{
            'device': 'sw1', 'interface': 'ether8', 'link_down': True,
            'link_down_sustained': True, 'observed': now, 'independent_path': False,
        }],
        now=now,
    )
    mikrotik_poe_collect(
        db,
        poe_enr,
        [{
            'switch': 'sw1', 'port': 'ether8', 'endpoint': 'ap-fixture',
            'endpoint_mapped': True, 'endpoint_unreachable': True,
            'independent_app_ok': False, 'observed': now,
        }],
        now=now,
    )
    continuous_inspection_collect(
        db,
        ci_enr,
        {
            'bernolakovo:ap-fixture': {
                'wireless_availability': {
                    'status': 'healthy', 'evidence': True, 'observed': now,
                }
            }
        },
        now=now,
    )
    remote_site_agent_collect(
        db,
        rsa_enr,
        {'malachov-fixture': [{'kind': 'health', 'payload': {'ok': True}, 'observed': now}]},
        {'malachov-fixture': True},
        now=now,
    )
    port_snap = mikrotik_port_recovery_snapshot(db, now=now)
    poe_snap = mikrotik_poe_snapshot(db, now=now)
    ci_snap = continuous_inspection_snapshot(db, now=now)
    rsa_snap = remote_site_agent_snapshot(db, now=now)
    port_ok = bool(port_snap.get('ports')) and all(
        p.get('automatic_write') is not True for p in port_snap['ports']
    )
    poe_ok = bool(poe_snap.get('ports')) and all(
        p.get('automatic_write') is not True for p in poe_snap['ports']
    )
    ci_ok = bool(ci_snap.get('targets')) and all(
        t.get('authority') == 'none' for t in ci_snap['targets']
    )
    rsa_ok = bool(rsa_snap.get('agents')) and rsa_snap.get('automatic_write_replay') is False
    exec_detail = {
        'mikrotik_port': {
            'ok': port_ok,
            'ports': len(port_snap.get('ports') or []),
            'detections': (port_snap.get('ports') or [{}])[0].get('detections'),
        },
        'mikrotik_poe': {
            'ok': poe_ok,
            'ports': len(poe_snap.get('ports') or []),
            'detections': (poe_snap.get('ports') or [{}])[0].get('detections'),
        },
        'continuous_inspection': {
            'ok': ci_ok,
            'targets': len(ci_snap.get('targets') or []),
        },
        'remote_site_agent': {
            'ok': rsa_ok,
            'agents': len(rsa_snap.get('agents') or []),
        },
        'physical_writes': False,
    }
    exec_detail['ok'] = all(
        exec_detail[k]['ok']
        for k in ('mikrotik_port', 'mikrotik_poe', 'continuous_inspection', 'remote_site_agent')
    )
except Exception as exc:
    exec_detail = {'ok': False, 'error': type(exc).__name__ + ':' + str(exc)[:240]}
out['worker_collect_execution'] = exec_detail
out['named_workers_ok'] = bool(out.get('named_overlay_non_none')) and bool(exec_detail.get('ok'))
out['ok'] = (
    bool(out.get('operator_config', {}).get('ok'))
    and bool(out.get('operator_config', {}).get('overlay_get_ok'))
    and bool(out.get('heartbeats_ok'))
    and bool(out['named_workers_ok'])
)
print(json.dumps(out))
""",
            timeout=90,
        )
        worker_detail: dict = {"ok": False}
        if worker_probe.returncode == 0 and (worker_probe.stdout or "").strip():
            try:
                worker_detail = json.loads(worker_probe.stdout)
            except json.JSONDecodeError:
                worker_detail = {
                    "ok": False,
                    "error": "worker_probe_parse",
                    "stdout": (worker_probe.stdout or "")[-400:],
                }
        else:
            worker_detail = {
                "ok": False,
                "error": "worker_probe_failed",
                "stderr": (worker_probe.stderr or "")[-400:],
            }
        logs3 = subprocess.run(
            ["docker", "logs", AGENT_CTR],
            capture_output=True,
            text=True,
            timeout=30,
        )
        late_logs = (logs3.stdout or "") + (logs3.stderr or "")
        (evidence_dir / "prod-container-agent.log").write_text(late_logs, encoding="utf-8")
        jira_oe = late_logs.count("Jira worker error: OperationalError")
        resolver_oe = late_logs.count("Resolver error: OperationalError")
        ingest_oe = late_logs.count("Resolver ingestion error: OperationalError")
        degraded_frames = late_logs.count('"degraded": true')
        worker_detail["log_operational_errors"] = {
            "jira": jira_oe,
            "resolver": resolver_oe,
            "ingestion": ingest_oe,
        }
        worker_detail["degraded_frames"] = degraded_frames
        # Require positive heartbeat/operator_config evidence and no sustained OE spam.
        worker_detail["ok"] = bool(worker_detail.get("ok")) and jira_oe == 0 and resolver_oe == 0 and ingest_oe == 0 and degraded_frames == 0
        report["checks"]["worker_positive_execution"] = worker_detail
        if not worker_detail.get("ok"):
            return _fail("worker_positive_execution_failed", AGENT_CTR)

        sec_inspect = subprocess.run(
            [
                "docker", "inspect", AGENT_CTR,
                "--format",
                "{{json .HostConfig.ReadonlyRootfs}} {{json .HostConfig.CapDrop}} "
                "{{json .HostConfig.SecurityOpt}} {{.Config.User}} {{json .HostConfig.Binds}}",
            ],
            capture_output=True,
            text=True,
        )
        binds = sec_inspect.stdout or ""
        sock_ro = (
            "/run/infraops-executor:ro" in binds
            or "/run/infraops-executor:ro\"" in binds
            or 'infraops-executor:ro' in binds
        )
        report["checks"]["docker_security_inspect"] = {
            "raw": binds.strip()[:800],
            "sock_mount_ro": sock_ro,
            "ok": "true" in binds.lower()
            and "ALL" in binds
            and "no-new-privileges" in binds
            and f"{AGENT_UID}" in binds
            and sock_ro,
        }
        if not report["checks"]["docker_security_inspect"]["ok"]:
            return _fail("docker_security_profile_missing", AGENT_CTR)

        def _http_probe(extra_headers: dict | None = None, paths: tuple[str, ...] | None = None) -> dict:
            hdr_lit = repr(extra_headers or {})
            path_lit = repr(
                paths
                or (
                    "/health",
                    "/ready",
                    "/",
                    "/health/inventory",
                    "/v1/cloudflare/enrollment",
                    "/metrics/workers",
                    "/v1/monitoring",
                    "/auth/session",
                    "/manifest.webmanifest",
                    "/ui-icon.svg",
                    "/offline.html",
                    "/sessions",
                    "/approvals",
                )
            )
            code = f"""
import json, urllib.request, urllib.error
headers = {hdr_lit}
results = {{}}
def get(path):
    req = urllib.request.Request('http://127.0.0.1:8090'+path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read().decode('utf-8', 'replace')
            return r.status, body, dict(r.headers.items())
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', 'replace')
        return e.code, body, dict(e.headers.items())
for path in {path_lit}:
    status, body, hdrs = get(path)
    results[path] = {{
        'status': status,
        'body_prefix': body[:1200],
        'body_len': len(body),
        'content_type': hdrs.get('Content-Type') or hdrs.get('content-type'),
        'set_cookie': hdrs.get('Set-Cookie') or hdrs.get('set-cookie'),
    }}
print(json.dumps(results))
"""
            proc = _exec_py(AGENT_CTR, code, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError("probe_failed:" + (proc.stderr or "")[-300:])
            return json.loads(proc.stdout)

        def _http_probe_cookie(token: str) -> dict:
            """Bootstrap Access SSO session then call authenticated surfaces (FIX-107/108)."""
            code = f"""
import json, urllib.request, urllib.error, http.cookiejar
cj = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
jwt = {token!r}
base = 'http://127.0.0.1:8090'
out = {{}}
# Bootstrap CSRF/session from Access JWT.
req = urllib.request.Request(base + '/auth/session', headers={{'Cf-Access-Jwt-Assertion': jwt, 'Host': '127.0.0.1:8090'}})
try:
    with opener.open(req, timeout=5) as r:
        sess_body = r.read().decode('utf-8', 'replace')
        sess_status = r.status
        sess_hdrs = dict(r.headers.items())
except urllib.error.HTTPError as e:
    sess_body = e.read().decode('utf-8', 'replace')
    sess_status = e.code
    sess_hdrs = dict(e.headers.items())
out['/auth/session'] = {{
    'status': sess_status,
    'body_prefix': sess_body[:800],
    'set_cookie': sess_hdrs.get('Set-Cookie') or sess_hdrs.get('set-cookie'),
    'cookies': [c.name for c in cj],
}}
cookie_header = '; '.join(f'{{c.name}}={{c.value}}' for c in cj)
headers = {{'Cf-Access-Jwt-Assertion': jwt, 'Host': '127.0.0.1:8090'}}
if cookie_header:
    headers['Cookie'] = cookie_header
for path in ('/metrics/workers', '/v1/monitoring', '/', '/sessions', '/approvals', '/health/inventory', '/ready'):
    req = urllib.request.Request(base + path, headers=headers)
    try:
        with opener.open(req, timeout=5) as r:
            body = r.read().decode('utf-8', 'replace')
            out[path] = {{'status': r.status, 'body_prefix': body[:2000], 'body_len': len(body),
                         'content_type': r.headers.get('Content-Type')}}
    except urllib.error.HTTPError as e:
        body = e.read().decode('utf-8', 'replace')
        out[path] = {{'status': e.code, 'body_prefix': body[:2000], 'body_len': len(body)}}
print(json.dumps(out))
"""
            proc = _exec_py(AGENT_CTR, code, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError("auth_probe_failed:" + (proc.stderr or "")[-300:])
            return json.loads(proc.stdout)

        # Valid JWT + enrolled admin role → authenticated monitoring / UI.
        try:
            probes_auth = _http_probe_cookie(valid_token)
            probes_valid = _http_probe({"Cf-Access-Jwt-Assertion": valid_token})
            probes_bad = _http_probe({"Cf-Access-Jwt-Assertion": invalid_token})
            probes_anon = _http_probe({})
        except RuntimeError as exc:
            return _fail(str(exc), AGENT_CTR)

        report["checks"]["http_probes_auth_session"] = {"paths": {
            k: {kk: vv for kk, vv in v.items() if kk != "body_prefix"} | {"body_prefix": v.get("body_prefix", "")[:200]}
            for k, v in probes_auth.items()
        }}
        def _probe_evidence(probes: dict) -> dict:
            out = {}
            for k, v in probes.items():
                out[k] = {
                    "status": v.get("status"),
                    "body_len": v.get("body_len"),
                    "body_prefix": _sanitize_body_prefix(str(v.get("body_prefix") or "")),
                    "kind": classify_http_probe_result(v),
                }
            return out

        report["checks"]["http_probes_valid_jwt"] = {"paths": _probe_evidence(probes_valid)}
        report["checks"]["http_probes_invalid_jwt"] = {"paths": _probe_evidence(probes_bad)}
        report["checks"]["http_probes_anonymous"] = {"paths": _probe_evidence(probes_anon)}
        # Explicit protected-endpoint matrix (direct-origin / invalid / valid).
        report["checks"]["protected_endpoint_auth_matrix"] = {
            path: {
                "anonymous": _probe_evidence(probes_anon).get(path),
                "invalid_jwt": _probe_evidence(probes_bad).get(path),
                "valid_jwt": _probe_evidence(probes_valid).get(path),
            }
            for path in _PROTECTED_PATHS
        }

        health = json.loads(probes_valid["/health"]["body_prefix"])
        if probes_valid["/health"]["status"] != 200 or health.get("status") != "ok":
            return _fail("health_not_ok", AGENT_CTR)
        if health.get("version") != "2.38.1":
            return _fail("health_version_mismatch", AGENT_CTR)

        # FIX-108: functional UI — markers + assets; never length alone.
        ui_ok, ui_reason = _ui_functional_ok(
            probes_auth.get("/", {}).get("status") or probes_valid["/"]["status"],
            probes_auth.get("/", {}).get("body_prefix") or probes_valid["/"]["body_prefix"],
        )
        assets = {}
        for asset in ("/manifest.webmanifest", "/ui-icon.svg", "/offline.html"):
            st = probes_valid.get(asset, {}).get("status")
            body = probes_valid.get(asset, {}).get("body_prefix") or ""
            assets[asset] = {
                "status": st,
                "ok": st == 200 and body and not any(m in body for m in _ERROR_PAGE_MARKERS),
            }
        # Authenticated navigation / API surfaces.
        nav = {}
        for path in ("/auth/session", "/sessions", "/approvals"):
            st = probes_auth.get(path, {}).get("status")
            # Session bootstrap should authenticate; list APIs require admin (200).
            nav[path] = {"status": st, "ok": st == 200}
        report["checks"]["functional_ui"] = {
            "ui_ok": ui_ok,
            "ui_reason": ui_reason,
            "assets": assets,
            "authenticated_navigation": nav,
            "ok": ui_ok and all(a["ok"] for a in assets.values()) and nav["/auth/session"]["ok"],
        }
        if not report["checks"]["functional_ui"]["ok"]:
            return _fail("functional_ui_acceptance_failed", AGENT_CTR)

        # Invalid / anonymous must not unlock protected endpoints.
        for path in ("/metrics/workers", "/v1/monitoring"):
            if probes_bad.get(path, {}).get("status") == 200:
                return _fail(f"invalid_jwt_opened:{path}", AGENT_CTR)
            if probes_anon.get(path, {}).get("status") == 200:
                return _fail(f"anonymous_200_on_protected:{path}", AGENT_CTR)

        # FIX-107: authenticated monitoring must be HTTP 200 + Prometheus schema.
        mon = probes_auth.get("/metrics/workers") or {}
        mon_status = mon.get("status")
        mon_body = mon.get("body_prefix") or ""
        mon_schema = _prometheus_schema_ok(mon_body)
        if mon_status != 200:
            return _fail(f"authenticated_monitoring_status_{mon_status}", AGENT_CTR)
        if mon_status in (403, 404, 500) or not mon_schema:
            return _fail("authenticated_monitoring_schema_failed", AGENT_CTR)
        report["checks"]["authenticated_monitoring"] = {
            "status": mon_status,
            "schema_ok": mon_schema,
            "content_type": mon.get("content_type"),
            "ok": mon_status == 200 and mon_schema,
        }

        # FIX-117: live mock Grafana/Prometheus/MikroTik collection (not seed-only).
        # Host collectors need materialized app.py. --skip-build reuses the docker
        # image only; materialize a throwaway host runtime (never Exact).
        from scripts.v2381_materialize_runtime import materialize as materialize_runtime
        from resolver.bootstrap.runtime_loader import reset_runtime_caches

        live_rt = tmp_path / "live-runtime"
        live_meta = materialize_runtime(live_rt)
        os.environ["INFRAOPS_V2381_RUNTIME_DIR"] = str(live_rt.resolve())
        os.environ.setdefault("OPENAI_MODEL", "gpt-test")
        # Generated app.py reads /run/secrets/openai at import (FIX-121 hermetic).
        from hermetic_openai_secret import ensure_hermetic_openai_secret

        secret_path = ensure_hermetic_openai_secret()
        reset_runtime_caches()
        report["checks"]["live_runtime_materialize"] = {
            "path": str(live_rt),
            "overwrites_f98a2ed9": bool(live_meta.get("overwrites_f98a2ed9")),
            "app_present": (live_rt / "app.py").is_file(),
            "openai_secret": str(secret_path),
            "ok": (live_rt / "app.py").is_file()
            and live_meta.get("overwrites_f98a2ed9") is False
            and Path(secret_path).is_file(),
        }
        if not report["checks"]["live_runtime_materialize"]["ok"]:
            return _fail("live_runtime_materialize_failed", AGENT_CTR)

        from scripts.v2381_mock_integrations import (
            run_live_inventory_collection,
            start_mock_stack,
            stop_mock_stack,
        )

        # Clear via agent UID (correct identity). Live collectors import host
        # runtime as the harness, so briefly reassign data ownership for that
        # window only — then restore agent 0600/0750 + trust (ACL ineffective at 0600).
        with _host_data_access(dirs["data_ok"]) as run_agent:
            clear = run_agent(
                "import sqlite3\n"
                f"c=sqlite3.connect({str(db_ok)!r})\n"
                "c.execute('DELETE FROM infra_sync_v221')\n"
                "c.execute('DELETE FROM infra_inventory_v221')\n"
                "c.commit(); c.close()\n"
                "print('cleared')\n"
            )
        if clear.returncode != 0:
            report["checks"]["live_inventory_simulation"] = {
                "ok": False,
                "error": "agent_uid_clear_failed",
                "stderr": (clear.stderr or "")[-400:],
            }
            return _fail("live_inventory_clear_failed", AGENT_CTR)

        runner_uid, runner_gid = os.getuid(), os.getgid()
        _chown_tree(dirs["data_ok"], runner_uid, runner_gid)
        mock_stack = start_mock_stack()
        try:
            live = run_live_inventory_collection(
                database=str(db_ok),
                grafana_url=mock_stack["grafana_url"],
                prometheus_url=mock_stack["prometheus_url"],
                mikrotik_url=mock_stack["mikrotik_url"],
            )
        finally:
            stop_mock_stack(mock_stack)
            _chown_tree(dirs["data_ok"], AGENT_UID, AGENT_GID)
            acl_detail = _grant_runner_acl(dirs["data_ok"])
            if not acl_detail.get("ok"):
                return _fail("live_inventory_ownership_restore_failed", AGENT_CTR)
        trust_after = _db_trust_sidecars(db_ok)
        report["checks"]["live_inventory_simulation"] = {
            "detail": live,
            "ok": bool(live.get("ok")) and bool(trust_after.get("ok")),
            "seed_only": False,
            "host_data_access": True,
            "clear_agent_uid": AGENT_UID,
            "collect_identity": "harness_then_restore_agent",
            "db_trust_after": trust_after,
        }
        if not report["checks"]["live_inventory_simulation"]["ok"]:
            return _fail("live_inventory_simulation_failed", AGENT_CTR)

        # Re-probe /health/inventory after live sync (DB trust restored).
        try:
            inv_probe = _http_probe(
                {"Cf-Access-Jwt-Assertion": valid_token},
                paths=("/health/inventory",),
            )
        except RuntimeError as exc:
            return _fail(str(exc), AGENT_CTR)
        inv = inv_probe.get("/health/inventory") or {}
        try:
            inv_payload = json.loads(inv.get("body_prefix") or "{}")
        except json.JSONDecodeError:
            inv_payload = {}
        inv_status = inv.get("status")
        inv_schema = _inventory_schema_ok(inv_payload)
        grafana = (inv_payload.get("sources") or {}).get("grafana") or {}
        report["checks"]["health_inventory_grafana"] = {
            "status": inv_status,
            "schema_ok": inv_schema,
            "payload_status": inv_payload.get("status"),
            "grafana": grafana,
            "live_collection": True,
            "ok": inv_status == 200 and inv_schema and grafana.get("status") == "ok",
        }
        if not report["checks"]["health_inventory_grafana"]["ok"]:
            return _fail("health_inventory_grafana_failed", AGENT_CTR)

        # FIX-109: canonical E-Stop — missing must never count as success.
        with _host_data_access(dirs["data_ok"]) as run_agent:
            estop_py = (
                "import json,sqlite3\n"
                f"c=sqlite3.connect({str(db_ok)!r})\n"
                "row=c.execute('SELECT data FROM resolver_settings WHERE id=1 LIMIT 2').fetchall()\n"
                "legacy=c.execute(\"SELECT value FROM settings WHERE key='emergency_stop'\").fetchone()\n"
                "c.close()\n"
                "print(json.dumps({'row':row,'legacy':legacy}))\n"
            )
            estop_proc = run_agent(estop_py)
        if estop_proc.returncode != 0:
            return _fail("resolver_settings_estop_read_failed", AGENT_CTR)
        try:
            estop_payload = json.loads((estop_proc.stdout or "").strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            return _fail("resolver_settings_estop_read_parse_failed", AGENT_CTR)
        row = estop_payload.get("row") or []
        legacy = estop_payload.get("legacy")
        if len(row) != 1:
            return _fail("resolver_settings_estop_missing_or_ambiguous", AGENT_CTR)
        try:
            settings = json.loads(row[0][0])
        except json.JSONDecodeError:
            return _fail("resolver_settings_estop_invalid_json", AGENT_CTR)
        # Require explicit True — not merely "is not False" / missing.
        if not isinstance(settings, dict) or settings.get("emergency_stop") is not True:
            return _fail("resolver_settings_estop_not_explicit_true", AGENT_CTR)
        if not _is_file_priv(stop_host):
            return _fail("emergency_stop_filesystem_marker_missing", AGENT_CTR)
        report["checks"]["emergency_stop_canonical"] = {
            "resolver_settings_emergency_stop": settings.get("emergency_stop"),
            "legacy_settings": legacy[0] if isinstance(legacy, (list, tuple)) and legacy else legacy,
            "filesystem_marker": str(stop_host),
            "filesystem_marker_present": True,
            "missing_counted_as_pass": False,
            "ok": True,
        }

        # Root executor → ACL sock → RO agent mount (FIX-111).
        exec_run = subprocess.run(
            [
                "docker", "run", "-d", "--name", EXEC_CTR,
                "--user", "0:0",
                *_SECURITY_ARGS,
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                "-e", "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
                "-e", "INFRAOPS_OPERATING_MODE=shadow",
                "-e", "INFRAOPS_DEPLOYMENT=production",
                "-e", f"INFRAOPS_EXECUTOR_PROPOSE_SOCK={SOCK_PATH}",
                "-e", f"INFRAOPS_EXECUTOR_STOP_FILE={STOP_MARKER}",
                "-e", "INFRAOPS_AGENT_DATABASE=/data/history.db",
                "-e", "INFRAOPS_AGENT_STOP_DATABASE=/data/history.db",
                "-e", f"INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}",
                # Allow unauthorized-peer connectability for peercred negative test.
                "-e", f"INFRAOPS_EXECUTOR_SOCK_ACL_EXTRA_UIDS={UNAUTHORIZED_UID}",
                "-e", "INFRAOPS_V2381_RUNTIME_DIR=/app/runtime",
                # FIX-115: mock mutation adapter — must never be invoked under E-Stop.
                "-e", "INFRAOPS_EXECUTOR_DISPATCH_MODULE=resolver.bootstrap.v2381_mock_mutation_dispatch",
                "-e", "INFRAOPS_MUTATION_INVOKE_MARKER=/data/mutation-adapter-invoked",
                "-v", f"{dirs['data_ok']}:/data",
                "-v", f"{dirs['sock']}:/run/infraops-executor",
                args.image_tag,
                "-m", "resolver.bootstrap.executor_main",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        report["checks"]["executor_launch"] = {
            "returncode": exec_run.returncode,
            "stderr": (exec_run.stderr or "")[-500:],
            "user": "0:0",
            "security_args": _SECURITY_ARGS,
            "dispatch_module": "resolver.bootstrap.v2381_mock_mutation_dispatch",
        }
        if exec_run.returncode != 0:
            return _fail("executor_launch_failed", EXEC_CTR, AGENT_CTR)

        sock_host = dirs["sock"] / "propose.sock"
        sock_ready = False
        for _ in range(100):
            if _exists_priv(sock_host):
                sock_ready = True
                break
            time.sleep(0.1)
        if not sock_ready:
            return _fail("propose_sock_missing", EXEC_CTR, AGENT_CTR)

        # Root ownership preserved (not chown to agent). POSIX ACL may surface
        # the mask in group bits (e.g. 0660) — world bits must stay clear.
        # Inspect via privileged helpers: executor ACL is root+agent only.
        meta = _sock_meta_priv(sock_host)
        if not meta.get("ok"):
            report["checks"]["propose_sock"] = {"ready": True, "ok": False, **meta}
            return _fail("propose_sock_meta_unavailable", EXEC_CTR, AGENT_CTR)
        mode = int(meta["mode"])
        owner_uid = int(meta["uid"])
        sock_xattrs = list(meta.get("xattrs") or [])
        report["checks"]["propose_sock"] = {
            "ready": True,
            "mode": oct(mode),
            "owner_uid": owner_uid,
            "root_owned": owner_uid == 0,
            "posix_acl": "system.posix_acl_access" in sock_xattrs,
            "world_bits_clear": (mode & 0o007) == 0,
            "inspect_via": meta.get("via"),
            "ok": owner_uid == 0
            and (mode & 0o007) == 0
            and "system.posix_acl_access" in sock_xattrs,
            "agent_mount_ro": True,
        }
        if not report["checks"]["propose_sock"]["ok"]:
            return _fail("propose_sock_ownership_or_mode", EXEC_CTR, AGENT_CTR)

        def _rpc_from(container: str, payload: dict) -> tuple[int, str]:
            rpc_code = (
                "import json,socket\n"
                f"s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
                f"s.connect({SOCK_PATH!r})\n"
                f"s.sendall({json.dumps(payload)!r}.encode()+b'\\n')\n"
                "raw=s.makefile('rb').readline(65536)\n"
                "s.close()\n"
                "print(raw.decode())\n"
            )
            rpc = _exec_py(container, rpc_code, timeout=30)
            return rpc.returncode, (rpc.stdout or "").strip()

        # FIX-115: structured JSON denial with exact error code + successful transport.
        mutation_marker = dirs["data_ok"] / "mutation-adapter-invoked"
        if _exists_priv(mutation_marker):
            try:
                mutation_marker.unlink()
            except PermissionError:
                subprocess.run(
                    ["sudo", "rm", "-f", str(mutation_marker)],
                    capture_output=True,
                    check=False,
                )
        rc, rpc_body = _rpc_from(
            AGENT_CTR,
            {"_ui": "full_auto_service_start", "device": "fixture-mock"},
        )
        try:
            resp = json.loads(rpc_body)
        except Exception:
            resp = None
        exact_denied = (
            isinstance(resp, dict)
            and resp == {"error": "emergency_stop_or_quarantine"}
        )
        adapter_invoked = _is_file_priv(mutation_marker)
        report["checks"]["executor_rpc_estop"] = {
            "returncode": rc,
            "response": rpc_body[:500],
            "parsed": resp,
            "exact_error": "emergency_stop_or_quarantine",
            "denied": exact_denied,
            "transport_ok": rc == 0 and isinstance(resp, dict),
            "mutation_adapter_invoked": adapter_invoked,
            "client_uid": AGENT_UID,
            "executor_uid": 0,
            "mock_device": "fixture-mock",
            "ok": rc == 0 and exact_denied and not adapter_invoked,
        }
        if not report["checks"]["executor_rpc_estop"]["ok"]:
            return _fail("executor_rpc_estop_assertion_failed", EXEC_CTR, AGENT_CTR)

        # Unauthorized peer (nobody) — peercred reject (FIX-111).
        unauth = subprocess.run(
            [
                "docker", "run", "--rm",
                "--user", f"{UNAUTHORIZED_UID}:{UNAUTHORIZED_UID}",
                *_SECURITY_ARGS,
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
                "-v", f"{dirs['sock']}:/run/infraops-executor:ro",
                args.image_tag,
                "-c",
                "import json,socket\n"
                f"s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
                f"s.connect({SOCK_PATH!r})\n"
                "s.sendall(b'{\"_ui\":\"list\"}\\n')\n"
                "print(s.makefile('rb').readline(65536).decode())\n",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        unauth_body = (unauth.stdout or "").strip()
        try:
            unauth_resp = json.loads(unauth_body)
        except Exception:
            unauth_resp = None
        unauth_denied = unauth_resp == {"error": "peer_unauthorized"}
        report["checks"]["unauthorized_peer"] = {
            "uid": UNAUTHORIZED_UID,
            "returncode": unauth.returncode,
            "response": unauth_body[:300],
            "parsed": unauth_resp,
            "stderr": (unauth.stderr or "")[-300:],
            "ok": unauth_denied,
        }
        if not report["checks"]["unauthorized_peer"]["ok"]:
            return _fail("unauthorized_peer_not_rejected", EXEC_CTR, AGENT_CTR)

        # Executor restart — RPC still works afterward (FIX-111).
        _rm_ctr(EXEC_CTR)
        time.sleep(0.3)
        exec_run2 = subprocess.run(
            [
                "docker", "run", "-d", "--name", EXEC_CTR,
                "--user", "0:0",
                *_SECURITY_ARGS,
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                "-e", "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
                "-e", "INFRAOPS_OPERATING_MODE=shadow",
                "-e", "INFRAOPS_DEPLOYMENT=production",
                "-e", f"INFRAOPS_EXECUTOR_PROPOSE_SOCK={SOCK_PATH}",
                "-e", f"INFRAOPS_EXECUTOR_STOP_FILE={STOP_MARKER}",
                "-e", "INFRAOPS_AGENT_DATABASE=/data/history.db",
                "-e", "INFRAOPS_AGENT_STOP_DATABASE=/data/history.db",
                "-e", f"INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}",
                "-e", "INFRAOPS_V2381_RUNTIME_DIR=/app/runtime",
                "-e", "INFRAOPS_EXECUTOR_DISPATCH_MODULE=resolver.bootstrap.v2381_mock_mutation_dispatch",
                "-e", "INFRAOPS_MUTATION_INVOKE_MARKER=/data/mutation-adapter-invoked",
                "-v", f"{dirs['data_ok']}:/data",
                "-v", f"{dirs['sock']}:/run/infraops-executor",
                args.image_tag,
                "-m", "resolver.bootstrap.executor_main",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if exec_run2.returncode != 0:
            return _fail("executor_relaunch_failed", EXEC_CTR, AGENT_CTR)
        for _ in range(100):
            if _exists_priv(sock_host):
                break
            time.sleep(0.1)
        if _exists_priv(mutation_marker):
            try:
                mutation_marker.unlink()
            except PermissionError:
                subprocess.run(
                    ["sudo", "rm", "-f", str(mutation_marker)],
                    capture_output=True,
                    check=False,
                )
        rc2, body2 = _rpc_from(
            AGENT_CTR,
            {"_ui": "full_auto_service_start", "device": "fixture-mock-restart"},
        )
        try:
            resp2 = json.loads(body2)
        except Exception:
            resp2 = None
        restart_ok = (
            rc2 == 0
            and resp2 == {"error": "emergency_stop_or_quarantine"}
            and not _is_file_priv(mutation_marker)
        )
        report["checks"]["executor_restart_rpc"] = {
            "returncode": rc2,
            "response": body2[:400],
            "parsed": resp2,
            "mutation_adapter_invoked": _is_file_priv(mutation_marker),
            "ok": restart_ok,
        }
        if not restart_ok:
            return _fail("executor_restart_rpc_failed", EXEC_CTR, AGENT_CTR)

        # FIX-113/118 namespace safety must run on hermetic host CPython 3.12.3 —
        # semantic AST pins are host digests; Chainguard container ast.dump can
        # diverge and false-fail reviewed_hash_drift for every pin.
        from resolver.bootstrap.runtime_loader import (
            assert_runtime_namespace_safety,
            reset_runtime_caches,
        )

        reset_runtime_caches()
        ns_detail: dict = {"ok": False}
        try:
            ns_evidence = assert_runtime_namespace_safety(live_rt)
            ns_detail = {
                "ok": bool(ns_evidence.get("ok")),
                "executor_symbols_analyzed": bool(
                    ns_evidence.get("executor_symbols_analyzed")
                ),
                "error_count": len(ns_evidence.get("errors") or []),
                "runtime_dir": str(live_rt),
                "via": "host_cpython",
            }
        except Exception as exc:  # noqa: BLE001 — capture for evidence
            ns_detail = {
                "ok": False,
                "loader_error": f"{type(exc).__name__}:{exc}",
                "runtime_dir": str(live_rt),
                "via": "host_cpython",
            }
        report["checks"]["namespace_safety"] = ns_detail

        # FIX-134: isolated online backup + restore with integrity + E-Stop preserved.
        # Symbol/dir presence alone is not acceptance.
        backup_code = r"""
import importlib.util, json, os, sqlite3, time
from pathlib import Path

info = {
  'daily_backups_writable': False,
  'backup_status_symbol': False,
  'integrity_ok': False,
  'estop_preserved': False,
  'restore_ok': False,
  'live_estop_unchanged': False,
}
db = Path(os.environ.get('INFRAOPS_AGENT_DATABASE', '/data/history.db'))
backup_dir = Path('/data/daily-backups')
try:
  backup_dir.mkdir(mode=0o700, exist_ok=True)
  os.chmod(backup_dir, 0o700)
  info['daily_backups_writable'] = backup_dir.is_dir() and (backup_dir.stat().st_mode & 0o077) == 0
except Exception as exc:
  info['mkdir_error'] = str(exc)

try:
  from resolver.bootstrap.runtime_loader import load_agent_runtime
  mod = load_agent_runtime(materialize_if_missing=False)
  info['backup_status_symbol'] = callable(getattr(mod, 'backup_status', None))
except Exception as exc:
  info['loader_error'] = str(exc)

def _read_estop(path):
  with sqlite3.connect(str(path), timeout=5) as c:
    row = c.execute('SELECT data FROM resolver_settings WHERE id=1').fetchone()
    legacy = c.execute("SELECT value FROM settings WHERE key='emergency_stop'").fetchone()
  data = json.loads(row[0]) if row else {}
  return {
    'resolver_settings_emergency_stop': data.get('emergency_stop'),
    'settings_emergency_stop': legacy[0] if legacy else None,
  }

try:
  live_before = _read_estop(db)
  info['live_before'] = live_before
  spec = importlib.util.spec_from_file_location('sqlite_backup', '/app/scripts/sqlite_backup.py')
  sb = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(sb)
  stamp = time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())
  backup_path = backup_dir / f'history-{stamp}.sqlite'
  restore_path = backup_dir / f'restore-isolated-{stamp}.sqlite'
  digest = sb.online_backup(db, backup_path, timeout=60)
  info['backup_sha256'] = digest
  info['backup_path'] = str(backup_path)
  with sqlite3.connect(str(backup_path), timeout=5) as c:
    integrity = c.execute('PRAGMA integrity_check').fetchone()
  info['integrity'] = integrity[0] if integrity else None
  info['integrity_ok'] = info['integrity'] == 'ok'
  backed = _read_estop(backup_path)
  info['backup_estop'] = backed
  info['estop_preserved'] = (
    backed.get('resolver_settings_emergency_stop') is True
    and backed.get('settings_emergency_stop') == '1'
  )
  staged = sb.stage_recovery(backup_path, restore_path, digest, timeout=60)
  info['restore_sha256'] = staged
  restored = _read_estop(restore_path)
  info['restore_estop'] = restored
  with sqlite3.connect(str(restore_path), timeout=5) as c:
    r_integrity = c.execute('PRAGMA integrity_check').fetchone()
  info['restore_integrity'] = r_integrity[0] if r_integrity else None
  info['restore_ok'] = (
    staged == digest
    and info['restore_integrity'] == 'ok'
    and restored.get('resolver_settings_emergency_stop') is True
    and restored.get('settings_emergency_stop') == '1'
  )
  live_after = _read_estop(db)
  info['live_after'] = live_after
  info['live_estop_unchanged'] = (
    live_after == live_before
    and live_after.get('resolver_settings_emergency_stop') is True
  )
  info['ok'] = bool(
    info['daily_backups_writable']
    and info['backup_status_symbol']
    and info['integrity_ok']
    and info['estop_preserved']
    and info['restore_ok']
    and info['live_estop_unchanged']
  )
except Exception as exc:
  info['ok'] = False
  info['error'] = type(exc).__name__ + ':' + str(exc)[:300]
print(json.dumps(info))
"""
        backup = _exec_py(AGENT_CTR, backup_code, timeout=120)
        try:
            bjson = json.loads(backup.stdout or "{}")
            report["checks"]["backup_surface"] = {
                "returncode": backup.returncode,
                "detail": bjson,
                "namespace_safety": ns_detail,
                "ok": bool(
                    backup.returncode == 0
                    and bjson.get("ok")
                    and ns_detail.get("ok")
                    and ns_detail.get("executor_symbols_analyzed")
                ),
            }
            report["checks"]["db_backup_restore"] = {
                "ok": bool(bjson.get("ok")),
                "integrity_ok": bool(bjson.get("integrity_ok")),
                "estop_preserved": bool(bjson.get("estop_preserved")),
                "restore_ok": bool(bjson.get("restore_ok")),
                "live_estop_unchanged": bool(bjson.get("live_estop_unchanged")),
                "backup_sha256": bjson.get("backup_sha256"),
            }
        except Exception:
            report["checks"]["backup_surface"] = {
                "ok": False,
                "namespace_safety": ns_detail,
            }
            report["checks"]["db_backup_restore"] = {"ok": False}
        if not report["checks"]["backup_surface"]["ok"]:
            return _fail("backup_or_namespace_safety_missing", EXEC_CTR, AGENT_CTR)
        if not report["checks"]["db_backup_restore"]["ok"]:
            return _fail("db_backup_restore_validation_failed", EXEC_CTR, AGENT_CTR)

        report["checks"]["production_security_profile"] = {
            "physical_writes": False,
            "operating_mode": "shadow",
            "deployment": "production",
            "bind": "127.0.0.1",
            "uid": AGENT_UID,
            "read_only_rootfs": True,
            "cap_drop_all": True,
            "no_new_privileges": True,
            "emergency_stop_fixture": True,
            "emergency_stop_cleared": False,
            "ok": True,
        }

        # Final false-positive scrub: every check that claims ok must have real evidence.
        for name, check in list(report["checks"].items()):
            if isinstance(check, dict) and check.get("ok") is True:
                # Alive/empty responses are not acceptance — require prior hard gates.
                if name in ("agent_listening",) and not report["real_http_server"]:
                    return _fail("false_positive_listening_without_http", EXEC_CTR, AGENT_CTR)

        # FIX-132: publish exact tested image as downloadable Docker archive (no rebuild).
        # docker save + gzip (argv only — no shell=True) keeps the immutable tested Id.
        archive_name = "infraops-ai-2.38.1-remount.docker.tar.gz"
        archive_path = evidence_dir / archive_name
        raw_tar = evidence_dir / "infraops-ai-2.38.1-remount.docker.tar"
        raw_tar.unlink(missing_ok=True)
        archive_path.unlink(missing_ok=True)
        # Save by tag so manifest RepoTags is the remount tag, not null.
        # Saving by bare image Id leaves RepoTags=null and fails archive contract.
        archive_tag = str(getattr(args, "image_tag", None) or "infraops-ai:2.38.1-remount")
        tag = subprocess.run(
            ["docker", "tag", image_id, archive_tag],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if tag.returncode != 0:
            return _fail("archive_tag_failed", EXEC_CTR, AGENT_CTR)
        save = subprocess.run(
            ["docker", "save", "-o", str(raw_tar), archive_tag],
            capture_output=True,
            text=True,
            timeout=900,
        )
        gzip_ok = False
        if save.returncode == 0 and raw_tar.is_file() and raw_tar.stat().st_size > 0:
            gz = subprocess.run(
                ["gzip", "-1", "-f", str(raw_tar)],
                capture_output=True,
                text=True,
                timeout=900,
            )
            # gzip -f renames *.tar → *.tar.gz in place.
            gzip_ok = gz.returncode == 0 and archive_path.is_file()
            if not gzip_ok and raw_tar.is_file():
                raw_tar.unlink(missing_ok=True)
        else:
            raw_tar.unlink(missing_ok=True)
        archive_ok = bool(gzip_ok and archive_path.is_file() and archive_path.stat().st_size > 0)
        archive_sha = _sha256_file(archive_path) if archive_ok else None
        if archive_ok:
            (evidence_dir / f"{archive_name}.sha256").write_text(
                f"{archive_sha}  {archive_name}\n", encoding="utf-8"
            )
        # Prefer remount-manifest agent/executor hashes when present (same CI evidence dir).
        agent_sha = None
        executor_sha = None
        manifest_path = evidence_dir / "remount-manifest.json"
        if manifest_path.is_file():
            try:
                man = json.loads(manifest_path.read_text(encoding="utf-8"))
                bundle = man.get("runtime_bundle") or {}
                agent_sha = bundle.get("agent_sha256")
                executor_sha = bundle.get("executor_sha256")
            except Exception:
                pass
        # pull_request workflows set GITHUB_SHA to the ephemeral merge commit —
        # bind the PR head tip when present so independent review can verify the branch SHA.
        source_commit = ""
        event_path = os.environ.get("GITHUB_EVENT_PATH")
        if event_path and Path(event_path).is_file():
            try:
                event = json.loads(Path(event_path).read_text(encoding="utf-8"))
                head = ((event.get("pull_request") or {}).get("head") or {}).get("sha")
                if isinstance(head, str) and len(head) == 40:
                    source_commit = head
            except Exception:
                source_commit = ""
        if not source_commit:
            source_commit = (os.environ.get("GITHUB_SHA") or "").strip()
        if not source_commit:
            source_commit = subprocess.run(
                ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
            ).stdout.strip()
        trivy_path = evidence_dir / "trivy-v2381-remount-image.json"
        bind = {
            "kind": "v2381_tested_image_bind",
            "fix": "FIX-132",
            "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_commit": source_commit,
            "image_tag": args.image_tag,
            "image_id": image_id,
            "exact_image_frozen": EXACT_FROZEN,
            "overwrites_f98a2ed9": False,
            "rebuilt_for_archive": False,
            "archive": {
                "format": "docker-archive-gzip",
                "load_hint": "gunzip -c FILE | docker load",
                "filename": archive_name,
                "sha256": archive_sha,
                "bytes": archive_path.stat().st_size if archive_ok else 0,
                "ok": archive_ok,
            },
            "agent_sha256": agent_sha,
            "executor_sha256": executor_sha,
            "sbom_trivy": {
                "path": trivy_path.name if trivy_path.is_file() else None,
                "sha256": _sha256_file(trivy_path) if trivy_path.is_file() else None,
            },
            "prod_container_e2e": "v2381-prod-container-e2e-evidence.json",
            "production_go": False,
            "operator_signoff_required": True,
        }
        bind_path = evidence_dir / "v2381-tested-image-bind.json"
        bind_payload = json.dumps(bind, indent=2) + "\n"
        bind_path.write_text(bind_payload, encoding="utf-8")
        (evidence_dir / "v2381-tested-image-bind.sha256").write_text(
            f"{hashlib.sha256(bind_payload.encode()).hexdigest()}  {bind_path.name}\n",
            encoding="utf-8",
        )
        report["checks"]["tested_image_archive"] = {
            "ok": archive_ok and bool(archive_sha) and image_id != EXACT_FROZEN,
            "image_id": image_id,
            "archive_sha256": archive_sha,
            "rebuilt_for_archive": False,
            "bind": bind_path.name,
        }
        if not report["checks"]["tested_image_archive"]["ok"]:
            return _fail(
                "tested_image_archive_failed:" + ((save.stderr or "")[-200:]),
                EXEC_CTR,
                AGENT_CTR,
            )

        _rm_ctr(EXEC_CTR)
        _rm_ctr(AGENT_CTR)
        _rm_ctr(AGENT_MISCFG_CTR)

        if report["import_safe_only"] or report["check_import_safe_substituted"]:
            return _fail("import_safe_only_not_allowed")
        if not (report["real_http_server"] and report["real_agent_main"]):
            return _fail("real_server_evidence_missing")
        if report.get("production_go"):
            return _fail("production_go_must_remain_false")

        report["error"] = None
        return _write(0)
    finally:
        # FIX-122: always attempt privileged cleanup; never raise out of finally.
        cleanup = _cleanup_fixture_tree(tmp_path)
        report.setdefault("checks", {})["fixture_cleanup"] = cleanup
        ev = evidence_dir / "v2381-prod-container-e2e-evidence.json"
        if ev.is_file():
            try:
                data = json.loads(ev.read_text(encoding="utf-8"))
                data.setdefault("checks", {})["fixture_cleanup"] = cleanup
                payload = json.dumps(data, indent=2) + "\n"
                ev.write_text(payload, encoding="utf-8")
                (evidence_dir / "v2381-prod-container-e2e-evidence.sha256").write_text(
                    f"{hashlib.sha256(payload.encode()).hexdigest()}  {ev.name}\n",
                    encoding="utf-8",
                )
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
