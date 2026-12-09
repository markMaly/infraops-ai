#!/usr/bin/env python3
"""Post-deploy production readiness beyond HTTP /health version checks.

Read-only. Never authorizes physical recovery writes. Distinguishes process
liveness from deployment readiness. NOT_CONFIGURED mandatory checks never GO.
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

# Scope → checks that must PASS (never NOT_CONFIGURED / NOT_RUN) for GO.
MANDATORY_BY_SCOPE = {
    "production": (
        "health",
        "version",
        "ready_endpoint",
        "emergency_stop_clear",
        "deployed_commit",
        "pending_marker",
        "database",
        "unresolved_execution_claims",
    ),
    # Used by deploy.install immediately after restart: state file may still be
    # pending until install() clears it; commit check is deferred to operators.
    "post_install": (
        "health",
        "version",
        "ready_endpoint",
        "emergency_stop_clear",
        "database",
        "unresolved_execution_claims",
    ),
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _get_json(url: str, timeout: float = 3.0) -> tuple[int | None, dict | None, str | None]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(url, timeout=timeout) as resp:
            raw = resp.read(65536)
            if len(raw) >= 65536:
                return resp.status, None, "response_too_large"
            try:
                body = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return resp.status, None, "invalid_json"
            if not isinstance(body, dict):
                return resp.status, None, "invalid_body"
            return resp.status, body, None
    except urllib.error.HTTPError as exc:
        return exc.code, None, "http_error"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return None, None, type(exc).__name__


def _db_snapshot(database: Path) -> dict:
    if not database.is_file():
        return {"ok": False, "reason": "missing"}
    try:
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            integrity = db.execute("PRAGMA quick_check(1)").fetchone()
            if integrity is None or integrity[0] != "ok":
                return {"ok": False, "reason": "integrity"}
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for required in ("recovery_execution_claims", "recovery_execution_journal"):
                if required not in tables:
                    return {"ok": False, "reason": "missing_v237_safety_ledger", "missing": required}
            unresolved = 0
            unresolved = db.execute(
                """SELECT COUNT(*) FROM recovery_execution_claims
                   WHERE state IN ('executing','verifying','quarantined','reconciliation_required')"""
            ).fetchone()[0]
            pending_jira = 0
            if "jira_outbox" in tables:
                pending_jira = db.execute(
                    "SELECT COUNT(*) FROM jira_outbox WHERE status IN ('pending','claimed','dispatching','ambiguous')"
                ).fetchone()[0]
            stop = None
            if "resolver_settings" in tables:
                rows = db.execute("SELECT data FROM resolver_settings WHERE id=1 LIMIT 2").fetchall()
                if len(rows) != 1:
                    return {"ok": False, "reason": "ambiguous_resolver_settings"}
                settings = json.loads(rows[0][0])
                if not isinstance(settings, dict) or type(settings.get("emergency_stop")) is not bool:
                    return {"ok": False, "reason": "emergency_stop_not_bool"}
                stop = settings.get("emergency_stop")
            return {
                "ok": True,
                "unresolved_claims": int(unresolved),
                "jira_backlog": int(pending_jira),
                "emergency_stop": stop,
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
        "scope": scope,
        "checks": {},
    }
    checks = result["checks"]

    code, health, err = _get_json(health_url)
    if err or code != 200 or not isinstance(health, dict) or health.get("status") != "ok":
        checks["health"] = {"status": "FAIL", "error": err or f"http_{code}"}
    else:
        checks["health"] = {"status": "PASS", "version": health.get("version")}
        result["liveness"] = True
        if expected_version and health.get("version") != expected_version:
            checks["version"] = {"status": "FAIL", "found": health.get("version")}
        else:
            checks["version"] = {"status": "PASS", "version": health.get("version")}

    if ready_url:
        rcode, ready, rerr = _get_json(ready_url)
        if rerr or rcode != 200 or not isinstance(ready, dict) or ready.get("ready") is not True:
            checks["ready_endpoint"] = {"status": "FAIL", "error": rerr or f"http_{rcode}"}
        else:
            checks["ready_endpoint"] = {"status": "PASS"}
            stop = ready.get("unified_stop_active")
            if stop is True:
                checks["emergency_stop_clear"] = {"status": "FAIL"}
            elif stop is False:
                checks["emergency_stop_clear"] = {"status": "PASS"}
            else:
                # Unknown/invalid stop evidence blocks mutations and readiness.
                checks["emergency_stop_clear"] = {"status": "FAIL", "error": "stop_not_bool"}
    else:
        checks["ready_endpoint"] = {"status": "NOT_CONFIGURED"}
        checks["emergency_stop_clear"] = {"status": "NOT_CONFIGURED"}

    if state_path:
        path = Path(state_path)
        try:
            state = json.loads(path.read_text(encoding="utf-8"))
            if expected_commit and state.get("commit") != expected_commit:
                checks["deployed_commit"] = {
                    "status": "FAIL",
                    "found": state.get("commit"),
                    "expected": expected_commit,
                }
            else:
                checks["deployed_commit"] = {"status": "PASS", "commit": state.get("commit")}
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
        snap = _db_snapshot(Path(database))
        if snap.get("ok") is not True:
            checks["database"] = {"status": "FAIL", "detail": snap}
            checks["unresolved_execution_claims"] = {"status": "FAIL", "detail": snap}
        else:
            checks["database"] = {"status": "PASS", "detail": snap}
            if snap.get("unresolved_claims", 0) > 0:
                checks["unresolved_execution_claims"] = {
                    "status": "FAIL",
                    "count": snap["unresolved_claims"],
                }
            else:
                checks["unresolved_execution_claims"] = {"status": "PASS"}
            if snap.get("emergency_stop") is True:
                checks["emergency_stop_clear"] = {"status": "FAIL", "source": "database"}
            elif snap.get("emergency_stop") is False and checks.get("emergency_stop_clear", {}).get("status") == "NOT_CONFIGURED":
                checks["emergency_stop_clear"] = {"status": "PASS", "source": "database"}
    else:
        checks["database"] = {"status": "NOT_CONFIGURED"}
        checks["unresolved_execution_claims"] = {"status": "NOT_CONFIGURED"}

    mandatory_names = MANDATORY_BY_SCOPE[scope]
    failed = []
    for name in mandatory_names:
        row = checks.get(name) or {"status": "NOT_CONFIGURED"}
        if row.get("status") != "PASS":
            failed.append(name)
    result["ready"] = result["liveness"] is True and not failed
    result["decision"] = "GO" if result["ready"] else "NO_GO"
    result["failed"] = failed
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
    if args.expected_commit and not SHA.fullmatch(args.expected_commit):
        parser.error("expected-commit must be a 40-char SHA")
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
