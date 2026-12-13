"""JARVIS browser administrator authentication (sessions + Argon2id).

Machine-to-machine clients continue to use Bearer INFRAOPS_INTEGRATION_ADMIN_TOKEN.
Browser administration uses HttpOnly session cookies + CSRF — never localStorage secrets.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHash, VerifyMismatchError
except ImportError as exc:  # pragma: no cover - fail closed when dependency missing
    PasswordHasher = None  # type: ignore[misc, assignment]
    InvalidHash = VerifyMismatchError = Exception  # type: ignore[misc, assignment]
    _ARGON2_IMPORT_ERROR = exc
else:
    _ARGON2_IMPORT_ERROR = None

_LOCK = threading.RLock()
_HASHER = None
_AUDIT_HOOK = None
# Bound concurrent Argon2 verifies (BUG-FR-025 residual / audit R2 debt #7).
_VERIFY_CONCURRENCY = max(1, min(8, int(os.environ.get("JARVIS_LOGIN_VERIFY_CONCURRENCY", "2") or "2")))
_VERIFY_SEM = threading.BoundedSemaphore(_VERIFY_CONCURRENCY)

COOKIE_NAME = "jarvis_admin_session"
CSRF_HEADER = "X-Jarvis-CSRF"
CSRF_COOKIE = "jarvis_csrf"
DEFAULT_STATE_PATH = "/var/lib/infraops/jarvis-admin-auth.json"
DEFAULT_SESSION_DB = "/var/lib/infraops/jarvis-admin-sessions.sqlite3"


def _hash_session_id(session_id: str) -> str:
    """Store only hashed session identifiers (never plaintext at rest)."""
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


class AuthConfigError(RuntimeError):
    """Authentication cannot be initialized — fail closed."""


class AuthDenied(RuntimeError):
    """Authentication or authorization denied."""


@dataclass(frozen=True)
class AuthConfig:
    username: str
    password_file: str | None
    state_path: Path
    session_db: Path
    session_ttl_seconds: int
    idle_timeout_seconds: int
    max_login_attempts: int
    lockout_seconds: int


def _hasher():
    global _HASHER
    if _ARGON2_IMPORT_ERROR is not None or PasswordHasher is None:
        raise AuthConfigError(
            "argon2-cffi is required for JARVIS administrator authentication"
        )
    if _HASHER is None:
        _HASHER = PasswordHasher(
            time_cost=3,
            memory_cost=65536,
            parallelism=2,
            hash_len=32,
            salt_len=16,
            type=__import__("argon2").Type.ID,
        )
    return _HASHER


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise AuthConfigError(f"invalid integer for {name}") from exc
    if value <= 0:
        raise AuthConfigError(f"{name} must be positive")
    return value


def load_auth_config(environ: dict[str, str] | None = None) -> AuthConfig:
    env = os.environ if environ is None else environ
    username = (env.get("JARVIS_ADMIN_USERNAME") or "admin").strip()
    if not username or len(username) > 64 or any(c.isspace() for c in username):
        raise AuthConfigError("JARVIS_ADMIN_USERNAME invalid")
    password_file = (env.get("JARVIS_ADMIN_PASSWORD_FILE") or "").strip() or None
    state = Path(
        env.get("JARVIS_ADMIN_STATE_FILE")
        or env.get("INFRAOPS_JARVIS_ADMIN_STATE")
        or DEFAULT_STATE_PATH
    )
    session_db = Path(
        env.get("JARVIS_ADMIN_SESSION_DB")
        or env.get("INFRAOPS_JARVIS_ADMIN_SESSION_DB")
        or DEFAULT_SESSION_DB
    )
    ttl_hours = _env_int("JARVIS_SESSION_TTL_HOURS", 12)
    idle_minutes = _env_int("JARVIS_SESSION_IDLE_TIMEOUT_MINUTES", 30)
    return AuthConfig(
        username=username,
        password_file=password_file,
        state_path=state,
        session_db=session_db,
        session_ttl_seconds=ttl_hours * 3600,
        idle_timeout_seconds=idle_minutes * 60,
        max_login_attempts=_env_int("JARVIS_LOGIN_MAX_ATTEMPTS", 8),
        lockout_seconds=_env_int("JARVIS_LOGIN_LOCKOUT_SECONDS", 300),
    )


def set_audit_hook(hook) -> None:
    global _AUDIT_HOOK
    _AUDIT_HOOK = hook


def audit(event: str, **fields: Any) -> None:
    payload = {"event": event, "ts": int(time.time()), **fields}
    # Never log secrets.
    for key in ("password", "token", "hash", "csrf"):
        payload.pop(key, None)
    if _AUDIT_HOOK is not None:
        try:
            _AUDIT_HOOK(payload)
            return
        except Exception:
            pass
    # Best-effort stderr-free structured trail for tests/operators.
    path = os.environ.get("JARVIS_AUTH_AUDIT_LOG")
    if path:
        try:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, sort_keys=True) + "\n")
        except OSError:
            pass


def _read_state(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        raise AuthConfigError("administrator auth state unreadable")
    if not isinstance(data, dict):
        raise AuthConfigError("administrator auth state invalid")
    return data


def admin_initialized(config: AuthConfig | None = None) -> bool:
    cfg = config or load_auth_config()
    state = _read_state(cfg.state_path)
    return bool(state and state.get("password_hash") and state.get("username"))


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def hash_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 12 or len(password) > 256:
        raise AuthDenied("password does not meet length policy (12–256)")
    return _hasher().hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher().verify(password_hash, password)
    except (VerifyMismatchError, InvalidHash, TypeError, ValueError):
        return False


def initialize_admin_password(
    password: str,
    *,
    config: AuthConfig | None = None,
    force: bool = False,
    operator: str = "cli",
) -> dict[str, Any]:
    """Create administrator credentials. Refuses overwrite unless force=True."""
    cfg = config or load_auth_config()
    existing = _read_state(cfg.state_path)
    if existing and existing.get("password_hash") and not force:
        raise AuthDenied(
            "administrator already initialized; refusing overwrite "
            "(use explicit reset / --force after operator confirmation)"
        )
    password_hash = hash_password(password)
    payload = {
        "schema": 1,
        "username": cfg.username,
        "password_hash": password_hash,
        "algorithm": "argon2id",
        "updated_at": int(time.time()),
        "updated_by": operator[:128],
    }
    _atomic_write_json(cfg.state_path, payload)
    if force and existing:
        # Invalidate every browser session for the previous and new username.
        previous = str(existing.get("username") or "")
        if previous:
            revoke_all_sessions(previous, config=cfg)
        if cfg.username != previous:
            revoke_all_sessions(cfg.username, config=cfg)
    audit(
        "admin_password_initialized" if not existing else "admin_password_reset",
        username=cfg.username,
        operator=operator,
        force=bool(force),
    )
    return {"ok": True, "username": cfg.username, "state_path": str(cfg.state_path)}


def initialize_from_password_file(
    *,
    config: AuthConfig | None = None,
    force: bool = False,
    operator: str = "deploy",
) -> dict[str, Any] | None:
    """Initialize from JARVIS_ADMIN_PASSWORD_FILE when state is absent.

    Routine deploys call this with force=False so existing passwords are preserved.
    """
    cfg = config or load_auth_config()
    if admin_initialized(cfg) and not force:
        return None
    if not cfg.password_file:
        if admin_initialized(cfg):
            return None
        raise AuthConfigError(
            "administrator not initialized: set JARVIS_ADMIN_PASSWORD_FILE "
            "and run scripts/jarvis_admin_init.py"
        )
    path = Path(cfg.password_file)
    if not path.is_file():
        raise AuthConfigError(f"password file missing: {path}")
    password = path.read_text(encoding="utf-8").strip("\n")
    if password.endswith("\r"):
        password = password[:-1]
    if not password:
        raise AuthConfigError("password file empty")
    return initialize_admin_password(
        password, config=cfg, force=force, operator=operator
    )


def require_auth_ready(config: AuthConfig | None = None) -> AuthConfig:
    """Fail closed when browser auth cannot operate."""
    cfg = config or load_auth_config()
    _hasher()  # dependency gate
    if not admin_initialized(cfg):
        # Attempt one-time init from password file (no overwrite).
        initialize_from_password_file(config=cfg, force=False)
    if not admin_initialized(cfg):
        raise AuthConfigError("administrator authentication is not initialized")
    return cfg


def _client_key(remote: str | None) -> str:
    return (remote or "unknown")[:128]


def _mode_bits(path: Path) -> int:
    return path.stat().st_mode & 0o777


def _assert_secure_file(path: Path, *, label: str) -> None:
    """Fail closed when a session DB artifact is group/world accessible (BUG-FR-027)."""
    if not path.exists():
        return
    try:
        mode = _mode_bits(path)
    except OSError as exc:
        raise AuthConfigError(f"{label} permissions unreadable") from exc
    if mode & 0o077:
        raise AuthConfigError(f"{label} permissions insecure:{oct(mode)}")
    if hasattr(os, "geteuid"):
        try:
            owner = path.stat().st_uid
        except OSError as exc:
            raise AuthConfigError(f"{label} ownership unreadable") from exc
        if owner != os.geteuid():
            raise AuthConfigError(f"{label} ownership mismatch")


def _secure_path_mode(path: Path, mode: int) -> None:
    if not hasattr(os, "chmod"):
        return
    try:
        os.chmod(path, mode)
    except OSError as exc:
        raise AuthConfigError(f"unable to secure {path.name} permissions") from exc


def _secure_db_permissions(path: Path) -> None:
    """Secure session DB (+ WAL/SHM). Never chmod unrelated existing parents (BUG-FR-027)."""
    parent = path.parent
    created_parent = False
    try:
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
            created_parent = True
        elif not parent.is_dir():
            raise AuthConfigError("session database parent is not a directory")
    except OSError as exc:
        raise AuthConfigError("session database parent unavailable") from exc

    if created_parent:
        _secure_path_mode(parent, 0o700)
    else:
        # Existing parents (shared /var/lib/...) are inspected, not rewritten.
        try:
            parent_mode = _mode_bits(parent)
        except OSError as exc:
            raise AuthConfigError("session database parent permissions unreadable") from exc
        if parent_mode & 0o002:  # world-writable parent is unacceptable
            raise AuthConfigError(f"session database parent world-writable:{oct(parent_mode)}")

    if path.exists():
        # Existing DB must already be private — never silently ignore world/group bits.
        try:
            mode = _mode_bits(path)
        except OSError as exc:
            raise AuthConfigError("session database permissions unreadable") from exc
        if mode & 0o077:
            raise AuthConfigError(f"session database permissions insecure:{oct(mode)}")
        _assert_secure_file(path, label="session database")


def _secure_created_db_artifacts(path: Path) -> None:
    """After SQLite create/WAL, force private modes then fail closed if still wrong."""
    if path.exists():
        _secure_path_mode(path, 0o600)
        _assert_secure_file(path, label="session database")
    for suffix in ("-wal", "-shm"):
        side = Path(str(path) + suffix)
        if not side.exists():
            continue
        _secure_path_mode(side, 0o600)
        _assert_secure_file(side, label=f"session {suffix.lstrip('-')}")


def _connect_sessions(cfg: AuthConfig) -> sqlite3.Connection:
    parent = cfg.session_db.parent
    if parent.exists() and not parent.is_dir():
        raise AuthConfigError("session database parent is not a directory")
    _secure_db_permissions(cfg.session_db)
    conn = sqlite3.connect(str(cfg.session_db), timeout=30, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=30000")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    _secure_created_db_artifacts(cfg.session_db)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            id_hash TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            csrf TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked INTEGER NOT NULL DEFAULT 0,
            remote TEXT,
            user_agent TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS login_failures (
            client_key TEXT NOT NULL,
            failed_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS login_failures_client_time "
        "ON login_failures(client_key, failed_at)"
    )
    # Drop legacy plaintext session table if present from older builds.
    cols = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
    if "id" in cols and "id_hash" not in cols:
        conn.execute("DROP TABLE IF EXISTS sessions_legacy_plain")
        conn.execute("ALTER TABLE sessions RENAME TO sessions_legacy_plain")
        conn.execute(
            """
            CREATE TABLE sessions (
                id_hash TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                csrf TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                remote TEXT,
                user_agent TEXT
            )
            """
        )
        # Do not migrate plaintext ids — force re-login (session fixation / storage fix).
        conn.execute("DROP TABLE sessions_legacy_plain")
    _secure_created_db_artifacts(cfg.session_db)
    return conn


def register_login_failure(remote: str | None, config: AuthConfig | None = None) -> None:
    cfg = config or load_auth_config()
    key = _client_key(remote)
    now = time.time()
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            conn.execute(
                "DELETE FROM login_failures WHERE client_key=? AND failed_at < ?",
                (key, now - cfg.lockout_seconds),
            )
            conn.execute(
                "INSERT INTO login_failures(client_key, failed_at) VALUES (?,?)",
                (key, now),
            )
        finally:
            conn.close()


def clear_login_failures(remote: str | None, config: AuthConfig | None = None) -> None:
    cfg = config or load_auth_config()
    key = _client_key(remote)
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            conn.execute("DELETE FROM login_failures WHERE client_key=?", (key,))
        finally:
            conn.close()


def login_rate_limited(remote: str | None, config: AuthConfig | None = None) -> bool:
    cfg = config or load_auth_config()
    key = _client_key(remote)
    now = time.time()
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            conn.execute(
                "DELETE FROM login_failures WHERE client_key=? AND failed_at < ?",
                (key, now - cfg.lockout_seconds),
            )
            count = conn.execute(
                "SELECT COUNT(*) FROM login_failures WHERE client_key=?",
                (key,),
            ).fetchone()[0]
        finally:
            conn.close()
        return int(count) >= cfg.max_login_attempts


def cleanup_expired_sessions(config: AuthConfig | None = None, *, now: float | None = None) -> int:
    """Revoke expired sessions and prune old login failure rows."""
    cfg = config or load_auth_config()
    now_i = int(time.time() if now is None else now)
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            cur = conn.execute(
                "UPDATE sessions SET revoked=1 WHERE revoked=0 AND expires_at < ?",
                (now_i,),
            )
            revoked = cur.rowcount
            conn.execute(
                "DELETE FROM sessions WHERE revoked=1 AND expires_at < ?",
                (now_i - 7 * 86400,),
            )
            conn.execute(
                "DELETE FROM login_failures WHERE failed_at < ?",
                (float(now_i) - cfg.lockout_seconds * 4,),
            )
        finally:
            conn.close()
    if revoked:
        audit("admin_sessions_expired_cleanup", count=revoked)
    return revoked


def create_session(
    username: str,
    *,
    remote: str | None = None,
    user_agent: str | None = None,
    config: AuthConfig | None = None,
) -> dict[str, str]:
    cfg = config or load_auth_config()
    now = int(time.time())
    session_id = secrets.token_urlsafe(32)
    session_hash = _hash_session_id(session_id)
    csrf = secrets.token_urlsafe(32)
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            conn.execute(
                "INSERT INTO sessions(id_hash,username,csrf,created_at,last_seen,expires_at,revoked,remote,user_agent)"
                " VALUES(?,?,?,?,?,?,0,?,?)",
                (
                    session_hash,
                    username,
                    csrf,
                    now,
                    now,
                    now + cfg.session_ttl_seconds,
                    (remote or "")[:256],
                    (user_agent or "")[:256],
                ),
            )
        finally:
            conn.close()
    audit("admin_login_success", username=username, remote=remote)
    return {
        "session_id": session_id,
        "csrf": csrf,
        "username": username,
        "session_ttl_seconds": cfg.session_ttl_seconds,
    }


def _load_session(session_id: str, cfg: AuthConfig) -> dict[str, Any] | None:
    session_hash = _hash_session_id(session_id)
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            row = conn.execute(
                "SELECT id_hash,username,csrf,created_at,last_seen,expires_at,revoked "
                "FROM sessions WHERE id_hash=?",
                (session_hash,),
            ).fetchone()
        finally:
            conn.close()
    if not row:
        return None
    keys = ("id_hash", "username", "csrf", "created_at", "last_seen", "expires_at", "revoked")
    return dict(zip(keys, row))


def touch_session(session_id: str, config: AuthConfig | None = None) -> bool:
    cfg = config or load_auth_config()
    now = int(time.time())
    session_hash = _hash_session_id(session_id)
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            cur = conn.execute(
                "UPDATE sessions SET last_seen=? WHERE id_hash=? AND revoked=0 AND expires_at>=?",
                (now, session_hash, now),
            )
            return cur.rowcount == 1
        finally:
            conn.close()


def revoke_session(session_id: str, config: AuthConfig | None = None) -> None:
    cfg = config or load_auth_config()
    session_hash = _hash_session_id(session_id)
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            conn.execute("UPDATE sessions SET revoked=1 WHERE id_hash=?", (session_hash,))
        finally:
            conn.close()
    audit("admin_logout", session_prefix=session_id[:8])


def revoke_all_sessions(username: str, config: AuthConfig | None = None) -> int:
    cfg = config or load_auth_config()
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            cur = conn.execute(
                "UPDATE sessions SET revoked=1 WHERE username=? AND revoked=0",
                (username,),
            )
            count = cur.rowcount
        finally:
            conn.close()
    audit("admin_sessions_revoked", username=username, count=count)
    return count


def _reserve_login_attempt(remote: str | None, cfg: AuthConfig) -> None:
    """Atomically admit+reserve a login attempt under SQLite IMMEDIATE (BUG-FR-025)."""
    key = _client_key(remote)
    now = time.time()
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "DELETE FROM login_failures WHERE client_key=? AND failed_at < ?",
                (key, now - cfg.lockout_seconds),
            )
            count = int(
                conn.execute(
                    "SELECT COUNT(*) FROM login_failures WHERE client_key=?",
                    (key,),
                ).fetchone()[0]
            )
            if count >= cfg.max_login_attempts:
                conn.execute("COMMIT")
                audit("admin_login_rate_limited", remote=remote)
                raise AuthDenied("too many failed login attempts; try again later")
            # Reservation counts toward the limit until success clears the key.
            conn.execute(
                "INSERT INTO login_failures(client_key, failed_at) VALUES (?,?)",
                (key, now),
            )
            conn.execute("COMMIT")
        except AuthDenied:
            raise
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()


def authenticate_password(
    username: str,
    password: str,
    *,
    remote: str | None = None,
    config: AuthConfig | None = None,
) -> dict[str, str]:
    cfg = require_auth_ready(config)
    # BUG-FR-025: atomic admission+reservation before password verify.
    _reserve_login_attempt(remote, cfg)
    # Bound concurrent Argon2 work across threads (multi-worker still limited per process).
    if not _VERIFY_SEM.acquire(timeout=5.0):
        audit("admin_login_verify_busy", remote=remote)
        raise AuthDenied("authentication busy; try again later")
    try:
        state = _read_state(cfg.state_path) or {}
        expected_user = state.get("username") or cfg.username
        user_ok = hmac.compare_digest(str(expected_user), str(username or ""))
        hash_value = str(state.get("password_hash") or "")
        # Always run a verify attempt to keep failure work closer across branches.
        if not hash_value:
            hash_value = _hasher().hash("timing-pad-value!!")
        pass_ok = verify_password(hash_value, password or "")
        if not (user_ok and pass_ok and state.get("password_hash")):
            # Reservation already recorded as a failure row.
            audit("admin_login_failed", username=username, remote=remote)
            raise AuthDenied("invalid username or password")
        # BUG-FR-026: always propagate the active cfg.
        clear_login_failures(remote, config=cfg)
        return create_session(expected_user, remote=remote, config=cfg)
    finally:
        _VERIFY_SEM.release()


def validate_session(
    session_id: str | None,
    *,
    csrf: str | None = None,
    require_csrf: bool = False,
    config: AuthConfig | None = None,
) -> dict[str, Any] | None:
    """Atomically validate + touch; reject revoked/expired mid-flight (BUG-FR-024)."""
    if not session_id:
        return None
    cfg = config or load_auth_config()
    session_hash = _hash_session_id(session_id)
    now = int(time.time())
    with _LOCK:
        conn = _connect_sessions(cfg)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT id_hash,username,csrf,created_at,last_seen,expires_at,revoked "
                "FROM sessions WHERE id_hash=?",
                (session_hash,),
            ).fetchone()
            if not row:
                conn.execute("COMMIT")
                return None
            keys = ("id_hash", "username", "csrf", "created_at", "last_seen", "expires_at", "revoked")
            data = dict(zip(keys, row))
            if data.get("revoked"):
                conn.execute("COMMIT")
                return None
            if int(data["expires_at"]) < now:
                conn.execute("COMMIT")
                return None
            if now - int(data["last_seen"]) > cfg.idle_timeout_seconds:
                conn.execute(
                    "UPDATE sessions SET revoked=1 WHERE id_hash=?",
                    (session_hash,),
                )
                conn.execute("COMMIT")
                audit("admin_session_idle_expired", session_prefix=session_id[:8])
                return None
            if require_csrf:
                if not csrf or not hmac.compare_digest(str(data["csrf"]), str(csrf)):
                    conn.execute("COMMIT")
                    audit("admin_csrf_rejected", session_prefix=session_id[:8])
                    return None
            cur = conn.execute(
                "UPDATE sessions SET last_seen=? WHERE id_hash=? AND revoked=0 AND expires_at>=?",
                (now, session_hash, now),
            )
            if cur.rowcount != 1:
                conn.execute("COMMIT")
                return None
            conn.execute("COMMIT")
            return {"username": data["username"], "csrf": data["csrf"], "session_id": session_id}
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()


def parse_cookie_header(header: str | None, name: str) -> str | None:
    if not header:
        return None
    for part in header.split(";"):
        piece = part.strip()
        if not piece or "=" not in piece:
            continue
        key, value = piece.split("=", 1)
        if key.strip() == name:
            return value.strip()
    return None


def bearer_admin_authorized(authorization_values: list[str] | None, host_valid: bool) -> bool:
    """Existing machine-to-machine admin Bearer gate."""
    admin = os.environ.get("INFRAOPS_INTEGRATION_ADMIN_TOKEN", "")
    supplied = authorization_values or []
    return (
        bool(host_valid)
        and len(admin) >= 32
        and len(supplied) == 1
        and hmac.compare_digest(supplied[0].encode(), ("Bearer " + admin).encode())
    )


def origin_matches_host(
    *,
    origin_header: str | None,
    host_header: str | None,
    trusted_hosts: list[str] | None = None,
) -> bool:
    """Same-origin check for browser mutations (Cloudflare Tunnel compatible)."""
    if not origin_header or not host_header:
        return False
    try:
        origin = urlparse(origin_header.strip())
    except ValueError:
        return False
    if origin.scheme not in ("https", "http") or not origin.netloc:
        return False
    host = host_header.strip().lower().split(",")[0].strip()
    origin_host = origin.netloc.lower()
    allowed = {host}
    for item in trusted_hosts or []:
        if isinstance(item, str) and item.strip():
            allowed.add(item.strip().lower())
    # BUG-FR-015: require exact host:port match (or explicit trusted host with port).
    # Default-port equivalence only when Host omits the port and Origin uses :80/:443.
    if origin_host in allowed:
        return True
    host_name, _, host_port = host.partition(":")
    origin_name, _, origin_port = origin_host.partition(":")
    if host_name != origin_name:
        return False
    if not host_port and origin_port in ("", "80", "443"):
        # Host header without port — allow scheme-default Origin ports only.
        if origin.scheme == "https" and origin_port in ("", "443"):
            return True
        if origin.scheme == "http" and origin_port in ("", "80"):
            return True
        return False
    if not origin_port and host_port in ("80", "443"):
        if origin.scheme == "https" and host_port == "443":
            return True
        if origin.scheme == "http" and host_port == "80":
            return True
        return False
    return host_port == origin_port


def application_admin_authorized(
    *,
    host_valid: bool,
    authorization_values: list[str] | None,
    cookie_header: str | None,
    csrf_header: str | None,
    method: str,
    origin_header: str | None = None,
    host_header: str | None = None,
    trusted_hosts: list[str] | None = None,
    sec_fetch_site: str | None = None,
) -> bool:
    """Authorize privileged browser or M2M callers. Fail closed on auth errors.

    Browser mutations require an explicit CSRF header — the CSRF cookie alone is
    never accepted as a substitute (BUG-FR / FR-02).
    """
    if bearer_admin_authorized(authorization_values, host_valid):
        return True
    if not host_valid:
        return False
    try:
        require_auth_ready()
    except AuthConfigError:
        return False
    session_id = parse_cookie_header(cookie_header, COOKIE_NAME)
    require_csrf = method.upper() not in ("GET", "HEAD", "OPTIONS")
    if require_csrf:
        # Mandatory explicit header — never fall back to CSRF cookie value.
        if not csrf_header or not str(csrf_header).strip():
            audit("admin_csrf_header_missing")
            return False
        # Fail closed: browser mutations must present Origin and Host.
        # Cloudflare Tunnel / mobile: set JARVIS_TRUSTED_HOSTS to the public host.
        if not origin_header or not str(origin_header).strip() or not host_header or not str(host_header).strip():
            audit("admin_origin_or_host_missing")
            return False
        site = (sec_fetch_site or "").strip().lower()
        # BUG-FR-015: missing / "none" Sec-Fetch-Site is fail-closed for mutations;
        # only same-origin / same-site may proceed (still requires Origin match).
        if site not in ("same-origin", "same-site"):
            audit("admin_fetch_site_rejected", site=site or "missing")
            return False
        if not origin_matches_host(
            origin_header=origin_header,
            host_header=host_header,
            trusted_hosts=trusted_hosts,
        ):
            # Sec-Fetch-Site alone is never sufficient — Origin must match Host /
            # trusted hosts (closes prior fail-open residual).
            audit("admin_origin_rejected")
            return False
    row = validate_session(
        session_id,
        csrf=csrf_header if require_csrf else None,
        require_csrf=require_csrf,
    )
    return row is not None


def safe_next_path(candidate: str | None, default: str = "/") -> str:
    """Prevent open redirects — only same-origin relative paths or SPA hashes."""
    if not candidate:
        return default
    value = str(candidate).strip()
    if "\\" in value or "\n" in value or "\r" in value:
        return default
    # SPA internal hash routes (e.g. #settings) — no scheme/host.
    if value.startswith("#") and "://" not in value and not value.startswith("#//"):
        return value[:128]
    if not value.startswith("/") or value.startswith("//"):
        return default
    parsed = urlparse(value)
    if parsed.scheme or parsed.netloc or parsed.username or parsed.password:
        return default
    return value


def session_cookie_header(
    session_id: str,
    *,
    max_age: int,
    secure: bool = True,
) -> str:
    parts = [
        f"{COOKIE_NAME}={session_id}",
        "Path=/",
        "HttpOnly",
        "SameSite=Strict",
        f"Max-Age={max_age}",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def csrf_cookie_header(csrf: str, *, max_age: int, secure: bool = True) -> str:
    # Readable by JS for double-submit CSRF header; not a secret alone.
    parts = [
        f"{CSRF_COOKIE}={csrf}",
        "Path=/",
        "SameSite=Strict",
        f"Max-Age={max_age}",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def clear_session_cookie_header(*, secure: bool = True) -> str:
    parts = [f"{COOKIE_NAME}=", "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def clear_csrf_cookie_header(*, secure: bool = True) -> str:
    parts = [f"{CSRF_COOKIE}=", "Path=/", "SameSite=Strict", "Max-Age=0"]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def change_password(
    username: str,
    current_password: str,
    new_password: str,
    *,
    config: AuthConfig | None = None,
) -> None:
    cfg = require_auth_ready(config)
    state = _read_state(cfg.state_path) or {}
    if not hmac.compare_digest(str(state.get("username") or ""), username):
        raise AuthDenied("invalid credentials")
    if not verify_password(str(state.get("password_hash") or ""), current_password):
        raise AuthDenied("invalid credentials")
    initialize_admin_password(
        new_password, config=cfg, force=True, operator=username
    )
    audit("admin_password_changed", username=username)
