"""Official NordPass CLI adapter. Master Password is never stored or accepted here."""
import json
import os
import random
import shutil
import sqlite3
import subprocess
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path

from resolver.domain.credentials.profiles import nordpass_item_id_valid

NORDPASS_ALLOWED_COMMANDS = frozenset({
    ("--version",),
    ("whoami", "--format", "json"),
    ("folder", "list", "--format", "json"),
})
NORDPASS_SECRET_FIELDS = frozenset({"password", "note", "private_key", "credential", "custom"})
_TRANSIENT = frozenset({"RATE_LIMITED", "NORDPASS_UNAVAILABLE", "NETWORK_TIMEOUT"})
_NO_RETRY = frozenset({
    "VAULT_LOCKED", "SESSION_EXPIRED", "PERMISSION_DENIED", "CREDENTIAL_MISSING",
    "INVALID_CREDENTIAL", "UNSUPPORTED_OPERATION", "nordpass_command_rejected", "nordpass_cli_rejected",
})
_FLIGHT = {}
_FLIGHT_LOCK = threading.Lock()
_READ_CACHE = {}
_READ_LOCK = threading.Lock()
_METRIC_LOCK = threading.Lock()
_METRIC_MEMORY = {}
_METRIC_LAST_FLUSH = 0.0
_METRIC_SCHEMA_READY = set()


class NordPassProviderError(RuntimeError):
    def __init__(self, reason, *, retry_after=None):
        super().__init__(reason)
        self.retry_after = retry_after


def _env_int(name, default, lo, hi, environ=None):
    env = os.environ if environ is None else environ
    try:
        value = int(env.get(name) or default)
    except (TypeError, ValueError):
        value = default
    return value if lo <= value <= hi else default


def nordpass_limits(environ=None):
    """Application defaults. These are not official NordPass rate limits."""
    return {
        "max_requests_per_minute": _env_int("INFRAOPS_NORDPASS_MAX_REQUESTS_PER_MINUTE", 10, 1, 120, environ),
        "max_concurrent_requests": _env_int("INFRAOPS_NORDPASS_MAX_CONCURRENT_REQUESTS", 1, 1, 4, environ),
        "request_timeout_seconds": _env_int("INFRAOPS_NORDPASS_REQUEST_TIMEOUT_SECONDS", 15, 1, 60, environ),
        "max_retries": _env_int("INFRAOPS_NORDPASS_MAX_RETRIES", 3, 0, 5, environ),
        "min_sync_interval_seconds": _env_int("INFRAOPS_NORDPASS_MIN_SYNC_INTERVAL_SECONDS", 900, 60, 86400, environ),
        "metadata_cache_seconds": _env_int("INFRAOPS_NORDPASS_METADATA_CACHE_SECONDS", 300, 30, 3600, environ),
        "circuit_breaker_seconds": _env_int("INFRAOPS_NORDPASS_CIRCUIT_BREAKER_SECONDS", 300, 30, 3600, environ),
        "monitoring_freshness_seconds": _env_int("INFRAOPS_CREDENTIAL_MAX_FRESHNESS_MONITORING_SECONDS", 604800, 300, 2592000, environ),
        "recovery_freshness_seconds": _env_int("INFRAOPS_CREDENTIAL_MAX_FRESHNESS_RECOVERY_SECONDS", 86400, 300, 604800, environ),
        "official_nordpass_limit": False,
    }


def nordpass_runtime_mode(environ=None):
    env = os.environ if environ is None else environ
    mode = str(env.get("INFRAOPS_NORDPASS_MODE") or "NORDPASS_PROVISIONED").upper()
    if mode not in ("NORDPASS_DIRECT", "NORDPASS_PROVISIONED", "EXISTING_EXTERNAL_SECRET"):
        return "NORDPASS_PROVISIONED"
    return mode


def nordpass_cli_path(environ=None):
    env = os.environ if environ is None else environ
    configured = (env.get("INFRAOPS_NORDPASS_CLI") or "").strip()
    if configured:
        path = Path(configured)
        if path.name != "np" and env.get("INFRAOPS_NORDPASS_ALLOW_TEST_CLI") != "1":
            raise NordPassProviderError("nordpass_cli_rejected")
        if not path.is_file() or not os.access(path, os.X_OK):
            raise NordPassProviderError("nordpass_cli_unavailable")
        return str(path)
    found = shutil.which("np")
    if not found:
        raise NordPassProviderError("nordpass_cli_unavailable")
    return found


def _coordination_path(environ=None):
    env = os.environ if environ is None else environ
    configured = (env.get("INFRAOPS_NORDPASS_STATE") or "").strip()
    if configured:
        return configured
    root = Path(env.get("INFRAOPS_SECRET_DIR") or "/var/lib/infraops")
    try:
        root.mkdir(parents=True, exist_ok=True)
        return str(root / "nordpass-coordination.sqlite")
    except OSError:
        fallback = Path(env.get("TMPDIR") or "/tmp") / "infraops-nordpass-coordination.sqlite"
        return str(fallback)


def _coord(environ=None):
    path = _coordination_path(environ)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.execute("PRAGMA busy_timeout=30000")
    key = str(path)
    if key not in _METRIC_SCHEMA_READY:
        db.execute("CREATE TABLE IF NOT EXISTS nordpass_requests (ts REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS nordpass_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS nordpass_metrics (key TEXT PRIMARY KEY, value REAL NOT NULL)")
        db.execute(
            "CREATE TABLE IF NOT EXISTS nordpass_reservations (id TEXT PRIMARY KEY, owner TEXT NOT NULL, expires_at REAL NOT NULL)"
        )
        db.commit()
        _METRIC_SCHEMA_READY.add(key)
    return db


def _metric_flush_seconds(environ=None):
    return _env_int("INFRAOPS_METRICS_FLUSH_SECONDS", 30, 1, 3600, environ)


def nordpass_metrics_flush(environ=None, *, force=False):
    global _METRIC_LAST_FLUSH
    stamp = time.time()
    with _METRIC_LOCK:
        if not force and stamp - _METRIC_LAST_FLUSH < _metric_flush_seconds(environ):
            pending = dict(_METRIC_MEMORY)
            if not pending:
                return {"flushed": False, "pending": 0}
        pending = dict(_METRIC_MEMORY)
        _METRIC_MEMORY.clear()
        _METRIC_LAST_FLUSH = stamp
    if not pending:
        return {"flushed": False, "pending": 0}
    try:
        with closing(_coord(environ)) as db, db:
            for key, amount in pending.items():
                db.execute(
                    "INSERT INTO nordpass_metrics(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=value+excluded.value",
                    (key, float(amount)),
                )
        return {"flushed": True, "pending": len(pending)}
    except Exception:
        with _METRIC_LOCK:
            for key, amount in pending.items():
                _METRIC_MEMORY[key] = float(_METRIC_MEMORY.get(key) or 0) + float(amount)
        return {"flushed": False, "pending": len(pending), "metrics_unavailable": True}


def _metric_add(key, amount=1, environ=None):
    with _METRIC_LOCK:
        _METRIC_MEMORY[key] = float(_METRIC_MEMORY.get(key) or 0) + float(amount)
    nordpass_metrics_flush(environ)


def nordpass_metric_set(key, value, environ=None):
    with closing(_coord(environ)) as db, db:
        db.execute(
            "INSERT INTO nordpass_metrics(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, float(value)),
        )


def _state_get(key, environ=None):
    with closing(_coord(environ)) as db:
        row = db.execute("SELECT value FROM nordpass_state WHERE key=?", (key,)).fetchone()
    return None if not row else row[0]


def _state_set(key, value, environ=None):
    with closing(_coord(environ)) as db, db:
        db.execute(
            "INSERT INTO nordpass_state(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, str(value)),
        )


def nordpass_metrics_snapshot(environ=None):
    nordpass_metrics_flush(environ, force=True)
    with closing(_coord(environ)) as db:
        rows = dict(db.execute("SELECT key, value FROM nordpass_metrics").fetchall())
        recent = db.execute("SELECT COUNT(*) FROM nordpass_requests WHERE ts>=?", (time.time() - 60,)).fetchone()[0]
    with _METRIC_LOCK:
        for key, amount in _METRIC_MEMORY.items():
            rows[key] = float(rows.get(key) or 0) + float(amount)
    circuit = _state_get("circuit", environ) or "CLOSED"
    return {
        "requests_total": int(rows.get("requests_total") or 0),
        "request_duration_seconds": float(rows.get("request_duration_seconds") or 0),
        "rate_limited_total": int(rows.get("rate_limited_total") or 0),
        "sync_failures_total": int(rows.get("sync_failures_total") or 0),
        "last_successful_sync_timestamp": float(rows.get("last_successful_sync_timestamp") or 0),
        "circuit_breaker_state": circuit,
        "requests_coalesced_total": int(rows.get("requests_coalesced_total") or 0),
        "local_reads_total": int(rows.get("local_reads_total") or 0),
        "requests_last_minute": int(recent),
        "credentials_provisioned": int(rows.get("credentials_provisioned") or 0),
        "credentials_expiring": int(rows.get("credentials_expiring") or 0),
        "credentials_unavailable": int(rows.get("credentials_unavailable") or 0),
        "next_retry_at": float(_state_get("next_retry_at", environ) or 0),
        "secrets_returned": False,
        "limits": nordpass_limits(environ),
    }


def nordpass_metrics_text(environ=None):
    snap = nordpass_metrics_snapshot(environ)
    circuit = {"CLOSED": 0, "HALF_OPEN": 1, "OPEN": 2}.get(snap["circuit_breaker_state"], 2)
    lines = [
        "# HELP infraops_nordpass_requests_total NordPass CLI requests issued by this application.",
        "# TYPE infraops_nordpass_requests_total counter",
        "infraops_nordpass_requests_total %s" % snap["requests_total"],
        "# HELP infraops_nordpass_request_duration_seconds Cumulative NordPass CLI duration.",
        "# TYPE infraops_nordpass_request_duration_seconds counter",
        "infraops_nordpass_request_duration_seconds %s" % snap["request_duration_seconds"],
        "# HELP infraops_nordpass_rate_limited_total NordPass requests refused by the application budget.",
        "# TYPE infraops_nordpass_rate_limited_total counter",
        "infraops_nordpass_rate_limited_total %s" % snap["rate_limited_total"],
        "# HELP infraops_nordpass_sync_failures_total Failed NordPass synchronization attempts.",
        "# TYPE infraops_nordpass_sync_failures_total counter",
        "infraops_nordpass_sync_failures_total %s" % snap["sync_failures_total"],
        "# HELP infraops_nordpass_last_successful_sync_timestamp Last successful NordPass metadata synchronization.",
        "# TYPE infraops_nordpass_last_successful_sync_timestamp gauge",
        "infraops_nordpass_last_successful_sync_timestamp %s" % snap["last_successful_sync_timestamp"],
        "# HELP infraops_nordpass_circuit_breaker_state 0 closed, 1 half-open, 2 open.",
        "# TYPE infraops_nordpass_circuit_breaker_state gauge",
        "infraops_nordpass_circuit_breaker_state %s" % circuit,
        "# HELP infraops_nordpass_requests_coalesced_total Equivalent NordPass requests joined to one in-flight call.",
        "# TYPE infraops_nordpass_requests_coalesced_total counter",
        "infraops_nordpass_requests_coalesced_total %s" % snap["requests_coalesced_total"],
        "# HELP infraops_nordpass_local_reads_total Provisioned credential reads that did not call NordPass.",
        "# TYPE infraops_nordpass_local_reads_total counter",
        "infraops_nordpass_local_reads_total %s" % snap["local_reads_total"],
        "# HELP infraops_nordpass_credentials_provisioned Locally provisioned NordPass credential files.",
        "# TYPE infraops_nordpass_credentials_provisioned gauge",
        "infraops_nordpass_credentials_provisioned %s" % snap["credentials_provisioned"],
        "# HELP infraops_nordpass_credentials_expiring NordPass profiles with an expiry timestamp.",
        "# TYPE infraops_nordpass_credentials_expiring gauge",
        "infraops_nordpass_credentials_expiring %s" % snap["credentials_expiring"],
        "# HELP infraops_nordpass_credentials_unavailable Provisioned NordPass profiles missing a local secret.",
        "# TYPE infraops_nordpass_credentials_unavailable gauge",
        "infraops_nordpass_credentials_unavailable %s" % snap["credentials_unavailable"],
    ]
    return "\n".join(lines) + "\n"


def _classify_cli_failure(stderr, stdout, returncode=None):
    text = ((stderr or "") + "\n" + (stdout or "")).lower()
    retry_after = None
    for token in text.replace("=", " ").split():
        if token.isdigit() and "retry" in text:
            retry_after = int(token)
            break
    if returncode == 429 or "rate limit" in text or "too many" in text or "429" in text:
        return "RATE_LIMITED", retry_after
    if "permission" in text or "forbidden" in text or "denied" in text:
        return "PERMISSION_DENIED", None
    if "not signed" in text or "sign in" in text or "signin" in text or ("session" in text and "expir" in text):
        return "SESSION_EXPIRED", None
    if "unlock" in text or "locked" in text or "master password" in text:
        return "VAULT_LOCKED", None
    if "not found" in text or "no item" in text:
        return "CREDENTIAL_MISSING", None
    if "unsupported" in text:
        return "UNSUPPORTED_OPERATION", None
    return "NORDPASS_UNAVAILABLE", retry_after


def _circuit_allows(environ=None):
    state = _state_get("circuit", environ) or "CLOSED"
    opened_at = float(_state_get("circuit_opened_at", environ) or 0)
    hold = nordpass_limits(environ)["circuit_breaker_seconds"]
    if state == "OPEN" and time.time() >= opened_at + hold:
        _state_set("circuit", "HALF_OPEN", environ)
        return True
    return state != "OPEN"


def _circuit_record(success, environ=None):
    if success:
        _state_set("circuit", "CLOSED", environ)
        _state_set("failures", "0", environ)
        return
    failures = int(_state_get("failures", environ) or 0) + 1
    _state_set("failures", str(failures), environ)
    if failures >= 3 or (_state_get("circuit", environ) == "HALF_OPEN"):
        _state_set("circuit", "OPEN", environ)
        _state_set("circuit_opened_at", str(time.time()), environ)


def _reserve_budget(environ=None):
    limits = nordpass_limits(environ)
    now = time.time()
    reservation = uuid.uuid4().hex
    owner = "%s:%s" % (os.getpid(), threading.get_ident())
    expires_at = now + float(limits["request_timeout_seconds"])
    with closing(_coord(environ)) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM nordpass_requests WHERE ts<?", (now - 60,))
        db.execute("DELETE FROM nordpass_reservations WHERE expires_at<=?", (now,))
        used = db.execute("SELECT COUNT(*) FROM nordpass_requests").fetchone()[0]
        inflight = db.execute("SELECT COUNT(*) FROM nordpass_reservations").fetchone()[0]
        if used >= limits["max_requests_per_minute"] or inflight >= limits["max_concurrent_requests"]:
            db.execute("ROLLBACK")
            _metric_add("rate_limited_total", environ=environ)
            raise NordPassProviderError("RATE_LIMITED", retry_after=max(1, 60 - int(now % 60)))
        db.execute("INSERT INTO nordpass_requests(ts) VALUES (?)", (now,))
        db.execute(
            "INSERT INTO nordpass_reservations(id, owner, expires_at) VALUES (?, ?, ?)",
            (reservation, owner, expires_at),
        )
        db.execute(
            "INSERT INTO nordpass_state(key, value) VALUES ('inflight', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(inflight + 1),),
        )
        db.commit()
    return reservation


def _release_budget(reservation, environ=None):
    if not reservation:
        return
    with closing(_coord(environ)) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM nordpass_reservations WHERE id=?", (reservation,))
        inflight = db.execute("SELECT COUNT(*) FROM nordpass_reservations").fetchone()[0]
        db.execute(
            "INSERT INTO nordpass_state(key, value) VALUES ('inflight', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (str(inflight),),
        )
        db.commit()


def _execute_cli(command, timeout, environ):
    executable = nordpass_cli_path(environ)
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            [executable, *command],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={key: value for key, value in os.environ.items() if key != "NORDPASS_MASTER_PASSWORD"},
        )
    except FileNotFoundError as exc:
        raise NordPassProviderError("nordpass_cli_unavailable") from exc
    except subprocess.TimeoutExpired as exc:
        raise NordPassProviderError("NETWORK_TIMEOUT") from exc
    finally:
        _metric_add("request_duration_seconds", time.perf_counter() - started, environ)
        _metric_add("requests_total", environ=environ)
    if completed.returncode != 0:
        reason, retry_after = _classify_cli_failure(completed.stderr, completed.stdout, completed.returncode)
        raise NordPassProviderError(reason, retry_after=retry_after)
    return completed.stdout


def nordpass_run(args, *, timeout=None, environ=None):
    if not isinstance(args, (list, tuple)) or not args:
        raise NordPassProviderError("nordpass_command_rejected")
    command = tuple(str(part) for part in args)
    allowed = command in NORDPASS_ALLOWED_COMMANDS
    item_get = (
        len(command) >= 6
        and command[0] == "item"
        and command[1] == "get"
        and nordpass_item_id_valid(command[2])
        and command[3] == "--field"
        and command[5:] == ("--format", "json")
        and (command[4] in NORDPASS_SECRET_FIELDS or command[4].startswith("custom:"))
    )
    item_meta = (
        len(command) == 5
        and command[0] == "item"
        and command[1] == "get"
        and nordpass_item_id_valid(command[2])
        and command[3:] == ("--format", "json")
    )
    folder_items = (
        len(command) == 6
        and command[0] == "item"
        and command[1] == "list"
        and command[2] == "--folder"
        and command[4:] == ("--format", "json")
        and command[3]
        and "/" not in command[3]
    )
    if not (allowed or item_get or item_meta or folder_items):
        raise NordPassProviderError("nordpass_command_rejected")
    limits = nordpass_limits(environ)
    timeout = limits["request_timeout_seconds"] if timeout is None else timeout
    if not _circuit_allows(environ):
        raise NordPassProviderError("NORDPASS_UNAVAILABLE")
    key = command
    leader = False
    with _FLIGHT_LOCK:
        pending = _FLIGHT.get(key)
        if pending is None:
            pending = {"event": threading.Event(), "result": None, "error": None}
            _FLIGHT[key] = pending
            leader = True
        else:
            _metric_add("requests_coalesced_total", environ=environ)
    if not leader:
        pending["event"].wait(timeout + 30)
        if pending["error"] is not None:
            raise pending["error"]
        if pending["result"] is None:
            raise NordPassProviderError("NORDPASS_UNAVAILABLE")
        return pending["result"]
    error = None
    result = None
    try:
        attempt = 0
        while True:
            try:
                reservation = _reserve_budget(environ)
                try:
                    result = _execute_cli(command, timeout, environ)
                finally:
                    _release_budget(reservation, environ)
                _circuit_record(True, environ)
                break
            except NordPassProviderError as exc:
                reason = str(exc)
                if reason in _NO_RETRY or reason not in _TRANSIENT or attempt >= limits["max_retries"]:
                    if reason in ("NORDPASS_UNAVAILABLE", "NETWORK_TIMEOUT", "nordpass_cli_unavailable"):
                        _circuit_record(False, environ)
                    raise
                delay = exc.retry_after if exc.retry_after else min(8, (2 ** attempt) * 0.2)
                delay = min(float(delay), float(limits["request_timeout_seconds"])) + random.uniform(0, 0.2)
                _state_set("next_retry_at", str(time.time() + delay), environ)
                time.sleep(delay)
                attempt += 1
    except Exception as exc:
        error = exc
        raise
    finally:
        pending["result"] = result
        pending["error"] = error
        pending["event"].set()
        with _FLIGHT_LOCK:
            _FLIGHT.pop(key, None)
    return result


def nordpass_cached_status(environ=None):
    raw = _state_get("provider_status", environ)
    mode = nordpass_runtime_mode(environ)
    status = {
        "provider": "nordpass",
        "runtime_mode": mode,
        "unattended_direct_supported": False,
        "cli_available": False,
        "authenticated": False,
        "vault_locked": None,
        "session_expired": False,
        "account": None,
        "master_password_stored": False,
        "secrets_returned": False,
        "verification_fresh": False,
        "status_source": "unverified",
    }
    if raw:
        try:
            cached = json.loads(raw)
        except json.JSONDecodeError:
            cached = {}
        age = time.time() - float(cached.get("verified_at") or 0)
        status.update({key: cached.get(key, status.get(key)) for key in status})
        status["runtime_mode"] = mode
        status["verification_fresh"] = age <= nordpass_limits(environ)["metadata_cache_seconds"]
        status["status_source"] = "cached"
        status["verified_at"] = cached.get("verified_at")
    status.update(nordpass_metrics_snapshot(environ))
    status["secrets_returned"] = False
    return status


def nordpass_provider_status(environ=None, *, live=False):
    if not live:
        return nordpass_cached_status(environ)
    mode = nordpass_runtime_mode(environ)
    status = {
        "provider": "nordpass",
        "runtime_mode": mode,
        "unattended_direct_supported": False,
        "cli_available": False,
        "authenticated": False,
        "vault_locked": None,
        "session_expired": False,
        "account": None,
        "master_password_stored": False,
        "secrets_returned": False,
        "verified_at": time.time(),
        "status_source": "live",
    }
    try:
        nordpass_run(["--version"], environ=environ)
        status["cli_available"] = True
    except NordPassProviderError as exc:
        status["reason"] = str(exc)
        _state_set("provider_status", json.dumps(status), environ)
        return status
    try:
        raw = nordpass_run(["whoami", "--format", "json"], environ=environ)
        payload = json.loads(raw or "{}")
        status["authenticated"] = True
        status["account"] = payload.get("email") or payload.get("account")
        status["vault_locked"] = False
    except NordPassProviderError as exc:
        reason = str(exc)
        status["reason"] = reason
        status["session_expired"] = reason == "SESSION_EXPIRED"
        status["vault_locked"] = reason == "VAULT_LOCKED"
        status["authenticated"] = reason == "VAULT_LOCKED"
    except json.JSONDecodeError:
        status["reason"] = "NORDPASS_UNAVAILABLE"
    _state_set("provider_status", json.dumps(status), environ)
    return status


def nordpass_invalidate_read_cache(item_id=None):
    with _READ_LOCK:
        if item_id is None:
            _READ_CACHE.clear()
            return
        for key in [key for key in _READ_CACHE if key[1] == item_id]:
            _READ_CACHE.pop(key, None)


def nordpass_read_field(item_id, field="password", *, account=None, environ=None):
    if not nordpass_item_id_valid(item_id):
        raise NordPassProviderError("invalid_nordpass_item_id")
    env = os.environ if environ is None else environ
    expected = (account or env.get("INFRAOPS_NORDPASS_ACCOUNT") or "").strip()
    status = nordpass_cached_status(env)
    if not status.get("verification_fresh"):
        status = nordpass_provider_status(env, live=True)
    if not status["cli_available"]:
        raise NordPassProviderError(status.get("reason") or "nordpass_cli_unavailable")
    if status.get("session_expired") or not status["authenticated"]:
        raise NordPassProviderError(status.get("reason") or "SESSION_EXPIRED")
    if status.get("vault_locked"):
        raise NordPassProviderError("VAULT_LOCKED")
    if expected and status.get("account") and status["account"] != expected:
        raise NordPassProviderError("wrong_nordpass_account")
    cache_key = (_coordination_path(env), item_id, field, expected, status.get("account"))
    with _READ_LOCK:
        cached = _READ_CACHE.get(cache_key)
        if cached and cached[0] > time.time():
            _metric_add("requests_coalesced_total", environ=env)
            return cached[1]
    raw = nordpass_run(["item", "get", item_id, "--field", field, "--format", "json"], environ=env)
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise NordPassProviderError("nordpass_unavailable") from exc
    value = payload.get("value") if isinstance(payload, dict) else None
    if value is None and isinstance(payload, dict):
        value = payload.get(field) or payload.get("password")
    if not value:
        raise NordPassProviderError("CREDENTIAL_MISSING")
    secret = str(value).encode("utf-8")
    with _READ_LOCK:
        _READ_CACHE[cache_key] = (time.time() + 30, secret)
    return secret


def nordpass_item_metadata(item_id, *, environ=None):
    if not nordpass_item_id_valid(item_id):
        raise NordPassProviderError("invalid_nordpass_item_id")
    raw = nordpass_run(["item", "get", item_id, "--format", "json"], environ=environ)
    payload = json.loads(raw or "{}")
    if not isinstance(payload, dict):
        raise NordPassProviderError("CREDENTIAL_MISSING")
    return {
        "id": payload.get("id") or item_id,
        "title": payload.get("title") or payload.get("name"),
        "type": payload.get("type"),
        "folder": payload.get("folder"),
        "updated": payload.get("updated") or payload.get("modified"),
        "secrets_returned": False,
    }


def nordpass_folder_metadata(folder, *, environ=None):
    if not isinstance(folder, str) or not folder or "/" in folder:
        raise NordPassProviderError("invalid_nordpass_folder")
    cache_key = "folder:" + folder
    cached = _state_get(cache_key, environ)
    if cached:
        try:
            payload = json.loads(cached)
            if time.time() - float(payload.get("cached_at") or 0) <= nordpass_limits(environ)["metadata_cache_seconds"]:
                return payload.get("items") or []
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    raw = nordpass_run(["item", "list", "--folder", folder, "--format", "json"], environ=environ)
    rows = json.loads(raw or "[]")
    result = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        result.append({
            "id": row.get("id"),
            "title": row.get("title") or row.get("name"),
            "type": row.get("type"),
            "folder": folder,
            "secrets_returned": False,
        })
    _state_set(cache_key, json.dumps({"cached_at": time.time(), "items": result}), environ)
    return result


def nordpass_secret_root(environ=None):
    env = os.environ if environ is None else environ
    return Path(env.get("INFRAOPS_SECRET_DIR") or "/run/secrets")


def nordpass_write_provisioned_secret(ref, secret, *, environ=None):
    if not isinstance(ref, str) or not ref or "/" in ref or "\\" in ref or ref.startswith(".") or ".." in ref:
        raise NordPassProviderError("invalid_secret_ref")
    root = nordpass_secret_root(environ)
    if root.exists() and root.is_symlink():
        raise NordPassProviderError("secret_directory_symlink_rejected")
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    target = root / ref
    if target.exists() and target.is_symlink():
        raise NordPassProviderError("secret_symlink_rejected")
    tmp = root / (".np-" + ref + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp), flags, 0o600)
    try:
        os.write(fd, secret if isinstance(secret, (bytes, bytearray)) else str(secret).encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    if target.is_symlink():
        target.unlink()
        raise NordPassProviderError("secret_symlink_rejected")
    return {"provisioned": True, "path_traversal_blocked": True, "secrets_returned": False}


def nordpass_read_provisioned_secret(ref, *, environ=None):
    if not isinstance(ref, str) or not ref or "/" in ref or ref.startswith(".") or ".." in ref:
        raise NordPassProviderError("invalid_secret_ref")
    roots = []
    configured = nordpass_secret_root(environ)
    roots.append(configured)
    if Path("/run/secrets") not in roots:
        roots.append(Path("/run/secrets"))
    for root in roots:
        candidate = root / ref
        if candidate.is_symlink():
            raise NordPassProviderError("secret_symlink_rejected")
        if candidate.is_file():
            _metric_add("local_reads_total", environ=environ)
            return candidate.read_bytes().strip()
    raise NordPassProviderError("provisioned_credential_unavailable")


class NordPassSecretProvider:
    name = "nordpass"

    def __init__(self, store=None):
        self.store = store

    def available(self):
        mode = nordpass_runtime_mode()
        if mode == "NORDPASS_DIRECT":
            status = nordpass_cached_status()
            return bool(status.get("cli_available") and status.get("authenticated") and status.get("vault_locked") is False and status.get("verification_fresh"))
        return True

    def put(self, ref, secret):
        raise NordPassProviderError("nordpass_secrets_are_externally_managed")

    def get(self, ref):
        mode = nordpass_runtime_mode()
        if mode == "EXISTING_EXTERNAL_SECRET":
            raise NordPassProviderError("existing_external_secret_required")
        if mode == "NORDPASS_PROVISIONED":
            return nordpass_read_provisioned_secret(ref)
        return nordpass_read_field(ref)
