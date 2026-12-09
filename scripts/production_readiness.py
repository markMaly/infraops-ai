#!/usr/bin/env python3
"""Post-deploy production readiness beyond HTTP /health version checks.

Read-only. Never authorizes physical recovery writes. Distinguishes:
- diagnostic liveness (never production GO)
- software_install readiness (engaged Emergency Stop is compatible)
- recovery_execution readiness (requires clear stop + unaccepted writes still denied)

NOT_CONFIGURED mandatory checks never GO. Production scopes require exact
expected SHA and expected version.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

SHA = re.compile(r"^[0-9a-f]{40}$")
VERSION = re.compile(r"^\d+\.\d+$")

# Scope → checks that must PASS (never NOT_CONFIGURED / NOT_RUN) for GO.
MANDATORY_BY_SCOPE = {
    # Operator post-deploy acceptance (stop must be clear for production GO).
    "production": (
        "health",
        "version",
        "expected_commit_provided",
        "expected_version_provided",
        "ready_endpoint",
        "deployed_commit",
        "pending_marker",
        "database",
        "resolver_settings",
        "unresolved_execution_claims",
        "stop_state_valid",
        "emergency_stop_clear",
    ),
    # deploy.install immediately after restart (pending may still exist until cleared).
    "post_install": (
        "health",
        "version",
        "expected_version_provided",
        "ready_endpoint",
        "database",
        "resolver_settings",
        "unresolved_execution_claims",
        "stop_state_valid",
    ),
    # Explicit software-install acceptance: engaged stop is allowed.
    "software_install": (
        "health",
        "version",
        "expected_commit_provided",
        "expected_version_provided",
        "ready_endpoint",
        "deployed_commit",
        "pending_marker",
        "database",
        "resolver_settings",
        "unresolved_execution_claims",
        "stop_state_valid",
    ),
    # Recovery mutation readiness: stop must be clear; physical writes still denied here.
    "recovery_execution": (
        "health",
        "version",
        "expected_commit_provided",
        "expected_version_provided",
        "ready_endpoint",
        "deployed_commit",
        "pending_marker",
        "database",
        "resolver_settings",
        "unresolved_execution_claims",
        "stop_state_valid",
        "emergency_stop_clear",
    ),
    # Liveness-only diagnostics: never returns GO for production decision.
    "diagnostic": ("health",),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _decode_json_body(raw: bytes, *, status: int | None) -> tuple[int | None, dict | None, str | None]:
    if len(raw) >= 65536:
        return status, None, "response_too_large"
    try:
        body = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return status, None, "invalid_json"
    if not isinstance(body, dict):
        return status, None, "invalid_body"
    return status, body, None


def _get_json(url: str, timeout: float = 3.0) -> tuple[int | None, dict | None, str | None]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(url, timeout=timeout) as resp:
            return _decode_json_body(resp.read(65536), status=resp.status)
    except urllib.error.HTTPError as exc:
        # /ready may return 503 while still advertising unified_stop_active.
        try:
            raw = exc.read(65536)
        except Exception:
            return exc.code, None, "http_error"
        status, body, err = _decode_json_body(raw, status=exc.code)
        if body is None:
            return status, None, err or "http_error"
        return status, body, None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, None, type(exc).__name__


def _db_snapshot(database: Path, *, require_v237_ledgers: bool = True) -> dict:
    if not database.is_file():
        return {"ok": False, "reason": "missing"}
    try:
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            integrity = db.execute("PRAGMA quick_check(1)").fetchone()
            if integrity is None or integrity[0] != "ok":
                return {"ok": False, "reason": "integrity"}
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "resolver_settings" not in tables:
                return {"ok": False, "reason": "missing_resolver_settings"}
            rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
            if len(rows) != 1:
                return {"ok": False, "reason": "ambiguous_resolver_settings"}
            try:
                settings = json.loads(rows[0][0])
            except Exception:
                return {"ok": False, "reason": "resolver_settings_invalid_json"}
            if not isinstance(settings, dict) or type(settings.get("emergency_stop")) is not bool:
                return {"ok": False, "reason": "emergency_stop_not_bool"}
            stop = settings.get("emergency_stop")
            if require_v237_ledgers:
                for required in ("recovery_execution_claims", "recovery_execution_journal"):
                    if required not in tables:
                        return {"ok": False, "reason": "missing_v237_safety_ledger", "missing": required}
                unresolved = db.execute(
                    """SELECT COUNT(*) FROM recovery_execution_claims
                       WHERE state IN ('executing','verifying','quarantined','reconciliation_required')"""
                ).fetchone()[0]
            else:
                unresolved = 0
                if "recovery_execution_claims" in tables:
                    unresolved = db.execute(
                        """SELECT COUNT(*) FROM recovery_execution_claims
                           WHERE state IN ('executing','verifying','quarantined','reconciliation_required')"""
                    ).fetchone()[0]
            pending_jira = 0
            if "jira_outbox" in tables:
                pending_jira = db.execute(
                    "SELECT COUNT(*) FROM jira_outbox WHERE status IN ('pending','claimed','dispatching','ambiguous')"
                ).fetchone()[0]
            return {
                "ok": True,
                "unresolved_claims": int(unresolved),
                "jira_backlog": int(pending_jira),
                "emergency_stop": stop,
                "resolver_settings": True,
            }
    except Exception as exc:
        return {"ok": False, "reason": type(exc).__name__}


def evaluate(
    *,
    health_url: str,
    ready_url: str | None = None,
    expected_version: str | None = None,
    expected_commit: str | None = None,
    database: str | None = None,
    state_path: str | None = None,
    scope: str = "production",
    require_v237_ledgers: bool = True,
) -> dict:
    if scope not in MANDATORY_BY_SCOPE:
        raise ValueError("invalid_readiness_scope")
    result = {
        "observed": time.time(),
        "decision": "NO_GO",
        "release_authorized": False,
        "physical_writes_authorized": False,
        "liveness": False,
        "ready": False,
        "software_install_ready": False,
        "recovery_execution_ready": False,
        "scope": scope,
        "checks": {},
    }
    checks = result["checks"]

    # Explicit identity requirements for production-class scopes.
    if scope in ("production", "software_install", "recovery_execution"):
        if not isinstance(expected_commit, str) or not SHA.fullmatch(expected_commit):
            checks["expected_commit_provided"] = {"status": "FAIL", "error": "missing_or_invalid_sha"}
        else:
            checks["expected_commit_provided"] = {"status": "PASS", "commit": expected_commit}
        if not isinstance(expected_version, str) or not VERSION.fullmatch(expected_version):
            checks["expected_version_provided"] = {"status": "FAIL", "error": "missing_or_invalid_version"}
        else:
            checks["expected_version_provided"] = {"status": "PASS", "version": expected_version}
    elif scope == "post_install":
        if not isinstance(expected_version, str) or not VERSION.fullmatch(expected_version):
            checks["expected_version_provided"] = {"status": "FAIL", "error": "missing_or_invalid_version"}
        else:
            checks["expected_version_provided"] = {"status": "PASS", "version": expected_version}
        if expected_commit is not None:
            if not isinstance(expected_commit, str) or not SHA.fullmatch(expected_commit):
                checks["expected_commit_provided"] = {"status": "FAIL", "error": "invalid_sha"}
            else:
                checks["expected_commit_provided"] = {"status": "PASS", "commit": expected_commit}

    code, health, err = _get_json(health_url)
    if err or code != 200 or not isinstance(health, dict) or health.get("status") != "ok":
        checks["health"] = {"status": "FAIL", "error": err or f"http_{code}"}
    else:
        checks["health"] = {"status": "PASS", "version": health.get("version")}
        result["liveness"] = True
        found = health.get("version")
        if expected_version is None:
            if scope == "diagnostic":
                checks["version"] = {"status": "PASS", "version": found, "note": "diagnostic_unpinned"}
            else:
                checks["version"] = {"status": "FAIL", "error": "expected_version_required"}
        elif found != expected_version:
            checks["version"] = {"status": "FAIL", "found": found, "expected": expected_version}
        elif not isinstance(found, str) or not VERSION.fullmatch(str(found)):
            checks["version"] = {"status": "FAIL", "error": "malformed_version", "found": found}
        else:
            checks["version"] = {"status": "PASS", "version": found}

    runtime_stop = None
    if ready_url:
        rcode, ready, rerr = _get_json(ready_url)
        # For software install, /ready may report not-ready solely due to engaged stop.
        if rerr or not isinstance(ready, dict):
            checks["ready_endpoint"] = {"status": "FAIL", "error": rerr or f"http_{rcode}"}
        else:
            runtime_stop = ready.get("unified_stop_active")
            if type(runtime_stop) is not bool:
                checks["ready_endpoint"] = {"status": "FAIL", "error": "stop_not_bool"}
                checks["stop_state_valid"] = {"status": "FAIL", "error": "stop_not_bool"}
            elif scope in ("software_install", "post_install") and runtime_stop is True:
                # Engaged stop is a valid observed state for software install only.
                checks["ready_endpoint"] = {
                    "status": "PASS",
                    "ready": ready.get("ready"),
                    "unified_stop_active": True,
                    "note": "stop_engaged_compatible_with_software_install",
                }
                checks["emergency_stop_clear"] = {"status": "FAIL", "source": "ready"}
                checks["stop_state_valid"] = {"status": "PASS", "emergency_stop": True}
            elif ready.get("ready") is not True or rcode != 200:
                checks["ready_endpoint"] = {"status": "FAIL", "error": rerr or f"http_{rcode}"}
            else:
                checks["ready_endpoint"] = {"status": "PASS"}
                if runtime_stop is False:
                    checks["emergency_stop_clear"] = {"status": "PASS"}
                    checks["stop_state_valid"] = {"status": "PASS", "emergency_stop": False}
                else:
                    checks["emergency_stop_clear"] = {"status": "FAIL", "error": "stop_not_bool"}
                    checks["stop_state_valid"] = {"status": "FAIL", "error": "stop_not_bool"}
    else:
        checks["ready_endpoint"] = {"status": "NOT_CONFIGURED"}
        checks.setdefault("emergency_stop_clear", {"status": "NOT_CONFIGURED"})
        checks.setdefault("stop_state_valid", {"status": "NOT_CONFIGURED"})

    if state_path:
        path = Path(state_path)
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
            commit = state.get("commit")
            if not isinstance(commit, str) or not SHA.fullmatch(commit):
                checks["deployed_commit"] = {"status": "FAIL", "error": "state_missing_commit"}
            elif expected_commit and commit != expected_commit:
                checks["deployed_commit"] = {
                    "status": "FAIL",
                    "found": commit,
                    "expected": expected_commit,
                }
            else:
                checks["deployed_commit"] = {"status": "PASS", "commit": commit}
            if Path(str(state_path) + ".pending").exists():
                checks["pending_marker"] = {"status": "FAIL"}
            else:
                checks["pending_marker"] = {"status": "PASS"}
        except Exception as exc:
            checks["deployed_commit"] = {"status": "FAIL", "error": type(exc).__name__}
            checks.setdefault("pending_marker", {"status": "FAIL", "error": type(exc).__name__})
    else:
        checks["deployed_commit"] = {"status": "NOT_CONFIGURED"}
        checks["pending_marker"] = {"status": "NOT_CONFIGURED"}

    if database:
        snap = _db_snapshot(Path(database), require_v237_ledgers=require_v237_ledgers)
        if snap.get("ok") is not True:
            checks["database"] = {"status": "FAIL", "detail": snap}
            checks["resolver_settings"] = {"status": "FAIL", "detail": snap}
            checks["unresolved_execution_claims"] = {"status": "FAIL", "detail": snap}
            checks["stop_state_valid"] = {"status": "FAIL", "detail": snap}
        else:
            checks["database"] = {"status": "PASS", "detail": snap}
            checks["resolver_settings"] = {"status": "PASS"}
            if snap.get("unresolved_claims", 0) > 0:
                checks["unresolved_execution_claims"] = {
                    "status": "FAIL",
                    "count": snap["unresolved_claims"],
                }
            else:
                checks["unresolved_execution_claims"] = {"status": "PASS"}
            db_stop = snap.get("emergency_stop")
            if type(db_stop) is not bool:
                checks["stop_state_valid"] = {"status": "FAIL", "error": "emergency_stop_not_bool"}
            elif runtime_stop is not None and runtime_stop is not db_stop:
                checks["stop_state_valid"] = {
                    "status": "FAIL",
                    "error": "stop_observation_conflict",
                    "database": db_stop,
                    "runtime": runtime_stop,
                }
            else:
                checks["stop_state_valid"] = {"status": "PASS", "emergency_stop": db_stop}
                if db_stop is True:
                    checks["emergency_stop_clear"] = {"status": "FAIL", "source": "database"}
                else:
                    checks.setdefault("emergency_stop_clear", {"status": "PASS", "source": "database"})
    else:
        checks["database"] = {"status": "NOT_CONFIGURED"}
        checks["resolver_settings"] = {"status": "NOT_CONFIGURED"}
        checks["unresolved_execution_claims"] = {"status": "NOT_CONFIGURED"}

    mandatory_names = MANDATORY_BY_SCOPE[scope]
    failed = []
    for name in mandatory_names:
        row = checks.get(name) or {"status": "NOT_CONFIGURED"}
        if row.get("status") != "PASS":
            failed.append(name)

    # Diagnostic scope never becomes production GO.
    if scope == "diagnostic":
        result["ready"] = False
        result["decision"] = "NO_GO"
        result["failed"] = failed + (["diagnostic_never_production_go"] if not failed else [])
        result["liveness"] = result["liveness"] is True and "health" not in failed
        return result

    result["ready"] = result["liveness"] is True and not failed
    result["software_install_ready"] = result["ready"] and scope in (
        "production",
        "software_install",
        "post_install",
    )
    result["recovery_execution_ready"] = (
        result["ready"]
        and checks.get("emergency_stop_clear", {}).get("status") == "PASS"
        and scope == "recovery_execution"
    )
    result["decision"] = "GO" if result["ready"] else "NO_GO"
    result["failed"] = failed
    result["physical_writes_authorized"] = False
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--health-url", default="http://127.0.0.1:8090/health")
    parser.add_argument("--ready-url", default="")
    parser.add_argument("--expected-version", default="")
    parser.add_argument("--expected-commit", default="")
    parser.add_argument("--database", default="")
    parser.add_argument("--state-path", default="")
    parser.add_argument("--scope", default="production", choices=sorted(MANDATORY_BY_SCOPE))
    args = parser.parse_args()
    if args.scope != "diagnostic":
        if args.scope in ("production", "software_install", "recovery_execution"):
            if not SHA.fullmatch(args.expected_commit or ""):
                parser.error("expected-commit must be a 40-char SHA for this scope")
            if not VERSION.fullmatch(args.expected_version or ""):
                parser.error("expected-version required for this scope")
        elif args.scope == "post_install":
            if not VERSION.fullmatch(args.expected_version or ""):
                parser.error("expected-version required for post_install")
            if args.expected_commit and not SHA.fullmatch(args.expected_commit):
                parser.error("expected-commit must be a 40-char SHA when provided")
    report = evaluate(
        health_url=args.health_url,
        ready_url=args.ready_url or None,
        expected_version=args.expected_version or None,
        expected_commit=args.expected_commit or None,
        database=args.database or None,
        state_path=args.state_path or None,
        scope=args.scope,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("decision") == "GO" else 1


if __name__ == "__main__":
    raise SystemExit(main())
