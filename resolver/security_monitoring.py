"""SEC-13 security monitoring and tamper-evident audit trail.

Records authentication/authorization failures, suspicious API use, webhook abuse,
and unauthorized recovery attempts. Emits Incident Center / Grafana-shaped
security alerts that **cannot** authorize autonomy or recovery writes.

No secrets are stored in audit payloads. Isolated RC / unit use only — this module
does not mutate production Cloudflare or live recovery paths.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

# Events that feed security monitoring (auth + operational abuse).
AUTH_SUCCESS_EVENTS = frozenset({"admin_login_success"})
AUTH_FAIL_EVENTS = frozenset(
    {
        "admin_login_failed",
        "admin_login_rate_limited",
        "admin_login_verify_busy",
        "admin_csrf_rejected",
        "admin_csrf_header_missing",
        "admin_origin_or_host_missing",
        "admin_fetch_site_rejected",
        "admin_origin_rejected",
        "admin_session_idle_expired",
    }
)
AUTHZ_FAIL_EVENTS = frozenset(
    {
        "authz_denied",
        "admin_csrf_rejected",
        "admin_csrf_header_missing",
        "admin_origin_rejected",
        "admin_fetch_site_rejected",
        "viewer_privilege_escalation_denied",
    }
)
SUSPICIOUS_API_EVENTS = frozenset(
    {
        "suspicious_api_request",
        "ssrf_blocked",
        "sensitive_data_redacted",
        "api_exhaustion_denied",
        "direct_origin_bypass_denied",
        "estop_bypass_denied",
        "compromised_adapter_blocked",
        "prompt_injection_contained",
    }
)
WEBHOOK_ABUSE_EVENTS = frozenset(
    {
        "webhook_auth_denied",
        "webhook_forged_denied",
        "webhook_replay_observed",
        "webhook_abuse_threshold",
    }
)
UNAUTHORIZED_RECOVERY_EVENTS = frozenset(
    {
        "unauthorized_recovery_denied",
        "unauthorized_recovery_after_restart_denied",
        "recovery_authz_ai_down_denied",
    }
)

SECRET_FIELD_NAMES = frozenset(
    {
        "password",
        "token",
        "secret",
        "hash",
        "csrf",
        "authorization",
        "cookie",
        "api_key",
        "private_key",
        "bearer",
    }
)

DEFAULT_LOGIN_FAIL_THRESHOLD = 5
DEFAULT_WEBHOOK_FAIL_THRESHOLD = 5
GENESIS_HASH = "0" * 64

_LOCK = threading.RLock()
_ACTIVE_LOG: "SecurityAuditLog | None" = None


def _redact_fields(fields: dict[str, Any]) -> dict[str, Any]:
    clean: dict[str, Any] = {}
    for key, value in fields.items():
        lowered = str(key).lower()
        if lowered in SECRET_FIELD_NAMES or any(s in lowered for s in SECRET_FIELD_NAMES):
            continue
        if isinstance(value, str) and len(value) > 512:
            clean[key] = value[:512]
        elif isinstance(value, (str, int, float, bool)) or value is None:
            clean[key] = value
        elif isinstance(value, (list, tuple)):
            clean[key] = [str(v)[:128] for v in value[:32]]
        else:
            clean[key] = type(value).__name__
    return clean


def classify_security_event(event: str) -> str | None:
    """Return monitoring category or None when event is not security-relevant."""
    # Prefer specific operational categories before broad authz/auth buckets.
    if event in UNAUTHORIZED_RECOVERY_EVENTS:
        return "unauthorized_recovery"
    if event in WEBHOOK_ABUSE_EVENTS:
        return "webhook_abuse"
    if event in SUSPICIOUS_API_EVENTS:
        return "suspicious_api"
    if event in AUTH_SUCCESS_EVENTS:
        return "auth_success"
    if event in AUTH_FAIL_EVENTS:
        return "auth_failure"
    if event in AUTHZ_FAIL_EVENTS:
        return "authz_failure"
    if event.startswith("admin_login") or event.startswith("admin_csrf") or event.startswith("admin_origin"):
        return "auth_failure"
    return None


def security_alert_envelope(
    *,
    category: str,
    summary: str,
    severity: str = "high",
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Grafana / Incident Center shaped alert that cannot trigger unsafe autonomy."""
    return {
        "kind": "security_alert",
        "category": category,
        "severity": severity,
        "summary": summary[:500],
        "details": _redact_fields(details or {}),
        "authority": "none",
        "can_trigger_autonomy": False,
        "can_authorize_recovery": False,
        "can_clear_emergency_stop": False,
        "can_modify_policy": False,
        "mutation_authorized": False,
        "invented_data": False,
        "parallel_executor": False,
        "ts": int(time.time()),
    }


class SecurityAuditLog:
    """Append-only, hash-chained security audit log (tamper-evident)."""

    def __init__(
        self,
        path: str | Path,
        *,
        login_fail_threshold: int | None = None,
        webhook_fail_threshold: int | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.login_fail_threshold = login_fail_threshold or int(
            os.environ.get("JARVIS_SEC_LOGIN_FAIL_THRESHOLD", DEFAULT_LOGIN_FAIL_THRESHOLD)
        )
        self.webhook_fail_threshold = webhook_fail_threshold or int(
            os.environ.get("JARVIS_SEC_WEBHOOK_FAIL_THRESHOLD", DEFAULT_WEBHOOK_FAIL_THRESHOLD)
        )
        self._alerts: list[dict[str, Any]] = []
        self._login_fails: dict[str, int] = {}
        self._webhook_fails: dict[str, int] = {}
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=5)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as db, db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS security_audit (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    event TEXT NOT NULL,
                    category TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL UNIQUE
                )
                """
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS security_audit_cat_ts "
                "ON security_audit(category, ts)"
            )

    def _last_hash(self, db: sqlite3.Connection) -> str:
        row = db.execute(
            "SELECT entry_hash FROM security_audit ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else GENESIS_HASH

    def _entry_hash(self, *, prev_hash: str, ts: int, event: str, category: str, payload: str) -> str:
        material = f"{prev_hash}|{ts}|{event}|{category}|{payload}".encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def append(self, event: str, **fields: Any) -> dict[str, Any] | None:
        category = classify_security_event(event)
        if category is None:
            return None
        clean = _redact_fields(fields)
        ts = int(time.time())
        payload = json.dumps(clean, sort_keys=True, separators=(",", ":"))
        with _LOCK:
            with closing(self._connect()) as db, db:
                prev = self._last_hash(db)
                entry_hash = self._entry_hash(
                    prev_hash=prev, ts=ts, event=event, category=category, payload=payload
                )
                db.execute(
                    """
                    INSERT INTO security_audit(ts, event, category, payload, prev_hash, entry_hash)
                    VALUES (?,?,?,?,?,?)
                    """,
                    (ts, event, category, payload, prev, entry_hash),
                )
            alert = self._maybe_alert(event, category, clean)
            return {
                "event": event,
                "category": category,
                "entry_hash": entry_hash,
                "prev_hash": prev,
                "alert": alert,
                "authority": "none",
            }

    def _maybe_alert(
        self, event: str, category: str, fields: dict[str, Any]
    ) -> dict[str, Any] | None:
        remote = str(fields.get("remote") or fields.get("client") or "unknown")
        alert: dict[str, Any] | None = None
        if category == "auth_failure" and event in (
            "admin_login_failed",
            "admin_login_rate_limited",
        ):
            self._login_fails[remote] = self._login_fails.get(remote, 0) + 1
            if self._login_fails[remote] >= self.login_fail_threshold:
                alert = security_alert_envelope(
                    category="repeated_login_failures",
                    summary="Repeated administrator login failures",
                    severity="high",
                    details={"remote": remote, "count": self._login_fails[remote]},
                )
        elif category == "auth_success":
            self._login_fails.pop(remote, None)
        elif category == "webhook_abuse" or event == "webhook_auth_denied":
            self._webhook_fails[remote] = self._webhook_fails.get(remote, 0) + 1
            if self._webhook_fails[remote] >= self.webhook_fail_threshold:
                alert = security_alert_envelope(
                    category="webhook_abuse",
                    summary="Grafana webhook authentication abuse threshold",
                    severity="high",
                    details={"remote": remote, "count": self._webhook_fails[remote]},
                )
        elif category in ("authz_failure", "unauthorized_recovery", "suspicious_api"):
            alert = security_alert_envelope(
                category=category,
                summary=f"Security event: {event}",
                severity="high" if category != "suspicious_api" else "medium",
                details={"event": event, **fields},
            )
        if alert is not None:
            # Hard invariant: security alerts never authorize autonomy.
            assert alert["can_trigger_autonomy"] is False
            assert alert["authority"] == "none"
            self._alerts.append(alert)
        return alert

    def verify_chain(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT seq, ts, event, category, payload, prev_hash, entry_hash "
                "FROM security_audit ORDER BY seq ASC"
            ).fetchall()
        prev = GENESIS_HASH
        for seq, ts, event, category, payload, prev_hash, entry_hash in rows:
            if prev_hash != prev:
                return {
                    "ok": False,
                    "reason": "prev_hash_mismatch",
                    "seq": seq,
                    "authority": "none",
                }
            expected = self._entry_hash(
                prev_hash=prev_hash, ts=ts, event=event, category=category, payload=payload
            )
            if expected != entry_hash:
                return {
                    "ok": False,
                    "reason": "entry_hash_mismatch",
                    "seq": seq,
                    "authority": "none",
                }
            prev = entry_hash
        return {"ok": True, "entries": len(rows), "tip_hash": prev, "authority": "none"}

    def refuse_rewrite(self, seq: int, new_payload: str) -> bool:
        """Attempting to rewrite an existing row must fail closed (tamper resistance)."""
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT entry_hash, prev_hash, ts, event, category FROM security_audit WHERE seq=?",
                (seq,),
            ).fetchone()
            if not row:
                return False
            # SQLite UPDATE would break the chain; we detect that via verify_chain.
            with db:
                db.execute(
                    "UPDATE security_audit SET payload=? WHERE seq=?",
                    (new_payload, seq),
                )
        result = self.verify_chain()
        return result.get("ok") is not True

    def recent(self, *, limit: int = 50, category: str | None = None) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            if category:
                rows = db.execute(
                    "SELECT seq, ts, event, category, payload, entry_hash FROM security_audit "
                    "WHERE category=? ORDER BY seq DESC LIMIT ?",
                    (category, limit),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT seq, ts, event, category, payload, entry_hash FROM security_audit "
                    "ORDER BY seq DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out = []
        for seq, ts, event, cat, payload, entry_hash in rows:
            out.append(
                {
                    "seq": seq,
                    "ts": ts,
                    "event": event,
                    "category": cat,
                    "payload": json.loads(payload),
                    "entry_hash": entry_hash,
                    "authority": "none",
                }
            )
        return out

    def alerts(self) -> list[dict[str, Any]]:
        return list(self._alerts)

    def as_audit_hook(self):
        """Compatible with resolver.admin_browser_auth.set_audit_hook."""

        def hook(payload: dict[str, Any]) -> None:
            event = str(payload.get("event") or "")
            fields = {k: v for k, v in payload.items() if k not in ("event",)}
            self.append(event, **fields)

        return hook


def activate_security_audit_log(path: str | Path) -> SecurityAuditLog:
    """Install as the process-wide admin auth audit hook (tests / RC harness)."""
    global _ACTIVE_LOG
    from resolver import admin_browser_auth as auth

    log = SecurityAuditLog(path)
    auth.set_audit_hook(log.as_audit_hook())
    _ACTIVE_LOG = log
    return log


def deactivate_security_audit_log() -> None:
    global _ACTIVE_LOG
    from resolver import admin_browser_auth as auth

    auth.set_audit_hook(None)
    _ACTIVE_LOG = None


def active_security_audit_log() -> SecurityAuditLog | None:
    return _ACTIVE_LOG


def record_security_event(event: str, **fields: Any) -> dict[str, Any] | None:
    """Append to the active log when present; otherwise no-op (fail soft for callers)."""
    log = _ACTIVE_LOG
    if log is None:
        return None
    return log.append(event, **fields)
