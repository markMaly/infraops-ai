#!/usr/bin/env python3
"""Post-deploy production readiness beyond HTTP /health version checks.

Read-only. Never authorizes physical recovery writes. Distinguishes:
- diagnostic liveness (never production GO)
- software_install readiness (engaged Emergency Stop is compatible)
- recovery_execution readiness (requires clear stop + unaccepted writes still denied)

NOT_CONFIGURED mandatory checks never GO. Production scopes require exact
expected SHA and expected version, installed artifact digests, and running
process identity (PR11-AUD-009).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
	sys.path.insert(0, str(_REPO_ROOT))

SHA = re.compile(r"^[0-9a-f]{40}$")
VERSION = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")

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
        "installed_artifact_hashes",
        "running_process_identity",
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
        "installed_artifact_hashes",
        "running_process_identity",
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
        "installed_artifact_hashes",
        "running_process_identity",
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
        "installed_artifact_hashes",
        "running_process_identity",
    ),
    # Liveness-only diagnostics: never returns GO for production decision.
    "diagnostic": ("health",),
}


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def verify_trusted_artifact_path(path: Path) -> Path:
    """PR12-AUD-004: absolute regular file, trusted owner, no symlink/hardlink drift."""
    import stat as statmod

    path = Path(path)
    if not path.is_absolute():
        raise ValueError("artifact_path_not_absolute")
    try:
        info = path.lstat()
    except OSError as exc:
        raise ValueError("artifact_missing") from exc
    if statmod.S_ISLNK(info.st_mode):
        raise ValueError("artifact_symlink_forbidden")
    if not statmod.S_ISREG(info.st_mode):
        raise ValueError("artifact_not_regular_file")
    if info.st_nlink != 1:
        raise ValueError("artifact_hardlink_forbidden")
    uid = os.geteuid()
    if info.st_uid not in (0, uid):
        raise ValueError("artifact_untrusted_owner")
    if info.st_mode & 0o022:
        raise ValueError("artifact_writable_by_others")
    return path


def verify_installed_artifact_hashes(
    *,
    artifact_paths: dict[str, str],
    expected_hashes: dict[str, str],
) -> dict:
    """Compare live installed files to expected digests from trusted deployment state.

    PR12-AUD-004: paths must be trusted (absolute, regular, owner, no unsafe links)
    and the digest must be stable across a re-hash while verification runs.
    """
    if not isinstance(artifact_paths, dict) or not artifact_paths:
        raise ValueError("artifact_paths_required")
    if not isinstance(expected_hashes, dict) or not expected_hashes:
        raise ValueError("expected_hashes_required")
    required = ("agent_path", "executor_path")
    missing = [key for key in required if key not in artifact_paths or key not in expected_hashes]
    if missing:
        raise ValueError("missing_artifact_keys:" + ",".join(missing))
    observed = {}
    for key in required:
        expected = expected_hashes[key]
        if not isinstance(expected, str) or not HEX64.fullmatch(expected):
            raise ValueError(f"invalid_expected_hash:{key}")
        path = verify_trusted_artifact_path(Path(artifact_paths[key]))
        before = path.lstat()
        found = file_sha256(path)
        after = path.lstat()
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_size) != (
            after.st_dev,
            after.st_ino,
            after.st_mtime_ns,
            after.st_size,
        ):
            raise ValueError(f"artifact_identity_changed:{key}")
        found_again = file_sha256(path)
        if found != found_again:
            raise ValueError(f"artifact_hash_unstable:{key}")
        if found != expected:
            raise ValueError(f"artifact_hash_mismatch:{key}")
        observed[key] = found
    return {"hashes": observed, "trusted_paths": True}


def read_process_identity(pid: int, *, proc_root: Path | None = None) -> dict:
    """Linux /proc identity: cmdline + exe + UID + cgroup (no secrets)."""
    if type(pid) is not int or pid <= 0:
        raise ValueError("invalid_pid")
    root = Path("/proc") if proc_root is None else Path(proc_root)
    base = root / str(pid)
    if not base.is_dir():
        raise ValueError("process_not_found")
    raw = (base / "cmdline").read_bytes()
    if not raw or len(raw) > 8192:
        raise ValueError("cmdline_unreadable")
    # Preserve exact /proc cmdline (NUL-separated). Also expose a display form.
    cmdline_exact = raw.rstrip(b"\x00")
    cmdline_display = raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    exe = os.readlink(base / "exe")
    if not exe or len(exe) > 4096:
        raise ValueError("exe_unreadable")
    uid = None
    try:
        for line in (base / "status").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    uid = int(parts[1])
                break
    except OSError as exc:
        raise ValueError("status_unreadable") from exc
    if uid is None:
        raise ValueError("uid_unreadable")
    cgroup = None
    try:
        cgroup_raw = (base / "cgroup").read_text(encoding="utf-8", errors="replace").strip()
        if cgroup_raw and len(cgroup_raw) <= 8192:
            # First non-empty line; enough to bind systemd unit / slice identity.
            cgroup = cgroup_raw.splitlines()[0][:512]
    except OSError:
        cgroup = None
    return {
        "pid": pid,
        "cmdline": cmdline_display,
        "cmdline_exact": cmdline_exact,
        "exe": exe,
        "interpreter": exe,
        "uid": uid,
        "cgroup": cgroup,
    }


def discover_running_processes(
    *,
    agent_path: str,
    executor_path: str,
    proc_root: Path | None = None,
    identity_reader=None,
) -> list[dict]:
    """Discover exactly one agent and one executor under /proc by installed paths.

    Fail closed on missing or ambiguous matches. Never invents PIDs. Matching is
    by absolute path bytes in cmdline (not basename alone) so incidental names
    do not collide.
    """
    if not isinstance(agent_path, str) or not agent_path.startswith("/") or len(agent_path) > 4096:
        raise ValueError("agent_path_required")
    if not isinstance(executor_path, str) or not executor_path.startswith("/") or len(executor_path) > 4096:
        raise ValueError("executor_path_required")
    agent = Path(agent_path).resolve()
    executor = Path(executor_path).resolve()
    if agent == executor:
        raise ValueError("agent_executor_paths_identical")
    root = Path("/proc") if proc_root is None else Path(proc_root)
    reader = identity_reader or (lambda pid: read_process_identity(pid, proc_root=root))
    markers = {
        "agent": agent.as_posix().encode("utf-8"),
        "executor": executor.as_posix().encode("utf-8"),
    }
    found: dict[str, list[dict]] = {"agent": [], "executor": []}
    try:
        entries = list(root.iterdir())
    except OSError as exc:
        raise ValueError("proc_unreadable") from exc
    for entry in entries:
        name = entry.name
        if not name.isdigit():
            continue
        pid = int(name)
        if pid <= 0:
            continue
        try:
            observed = reader(pid)
        except (ValueError, OSError, FileNotFoundError):
            continue
        exact = observed.get("cmdline_exact")
        if not isinstance(exact, (bytes, bytearray)) or not exact:
            continue
        blob = bytes(exact)
        for role, needle in markers.items():
            if needle in blob:
                found[role].append(
                    {
                        "role": role,
                        "pid": pid,
                        "exe": observed.get("exe"),
                        "uid": observed.get("uid"),
                        "cgroup": observed.get("cgroup"),
                        "cmdline_exact": blob,
                    }
                )
    for role, rows in found.items():
        if not rows:
            raise ValueError(f"process_not_discovered:{role}")
        if len(rows) > 1:
            raise ValueError(f"process_discovery_ambiguous:{role}")
    # Soft interpreter signal during discovery; verify_running_process_identity enforces exe.
    result = []
    for role in ("agent", "executor"):
        row = found[role][0]
        exe = row.get("exe")
        if isinstance(exe, str) and exe and not (
            exe.endswith("/python3") or exe.endswith("/python") or "python" in Path(exe).name
        ):
            row = {**row, "interpreter_warning": "unexpected_exe"}
        result.append(row)
    return result


def verify_running_process_identity(
    *,
    process_specs: list[dict],
    identity_reader=read_process_identity,
    expected_deploy_generation: str | None = None,
) -> dict:
    """PR12-AUD-002/003 + Phase XXI: cmdline is necessary but not sufficient.

    Also binds interpreter (exe), UID, optional cgroup, artifact digest of the
    installed script path present on cmdline, and deploy generation when enrolled.
    Never reads or returns secrets.
    """
    if not isinstance(process_specs, list) or not 1 <= len(process_specs) <= 8:
        raise ValueError("process_specs_required")
    roles = []
    rows = []
    for spec in process_specs:
        if not isinstance(spec, dict):
            raise ValueError("invalid_process_spec")
        role = spec.get("role")
        if role not in ("agent", "executor"):
            raise ValueError("process_role_required")
        if role in roles:
            raise ValueError("duplicate_process_role")
        roles.append(role)
        pid = spec.get("pid")
        expected_exe = spec.get("exe")
        expected_cmdline = spec.get("cmdline_exact")
        if not isinstance(expected_exe, str) or not expected_exe.startswith("/") or len(expected_exe) > 4096:
            raise ValueError("expected_exe_required")
        if not isinstance(expected_cmdline, (bytes, bytearray)) or not expected_cmdline or len(expected_cmdline) > 8192:
            # Allow JSON/CLI string form using NUL escapes via list of argv parts.
            parts = spec.get("cmdline_argv")
            if isinstance(parts, list) and parts and len(parts) <= 64 and all(isinstance(p, str) and p for p in parts):
                expected_cmdline = "\x00".join(parts).encode("utf-8")
            else:
                raise ValueError("cmdline_exact_required")
        observed = identity_reader(pid)
        if observed.get("exe") != expected_exe and os.path.realpath(observed.get("exe") or "") != os.path.realpath(
            expected_exe
        ):
            raise ValueError("exe_mismatch")
        found_cmd = observed.get("cmdline_exact")
        if found_cmd != bytes(expected_cmdline):
            raise ValueError("cmdline_exact_mismatch")
        expected_uid = spec.get("uid")
        if expected_uid is not None:
            if type(expected_uid) is not int or expected_uid < 0:
                raise ValueError("expected_uid_invalid")
            if observed.get("uid") != expected_uid:
                raise ValueError("uid_mismatch")
        expected_cgroup = spec.get("cgroup_contains")
        if expected_cgroup is not None:
            if not isinstance(expected_cgroup, str) or not expected_cgroup or len(expected_cgroup) > 256:
                raise ValueError("expected_cgroup_invalid")
            cg = observed.get("cgroup") or ""
            if expected_cgroup not in cg:
                raise ValueError("cgroup_mismatch")
        artifact_path = spec.get("artifact_path")
        expected_artifact_sha256 = spec.get("artifact_sha256")
        artifact_ok = expected_artifact_sha256 is None and artifact_path is None
        if artifact_path is not None or expected_artifact_sha256 is not None:
            if not isinstance(artifact_path, str) or not artifact_path.startswith("/") or len(artifact_path) > 4096:
                raise ValueError("artifact_path_required")
            if not isinstance(expected_artifact_sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_artifact_sha256):
                raise ValueError("artifact_sha256_required")
            needle = artifact_path.encode("utf-8")
            if needle not in bytes(expected_cmdline):
                raise ValueError("artifact_not_on_cmdline")
            digest = hashlib.sha256(Path(artifact_path).read_bytes()).hexdigest()
            if digest != expected_artifact_sha256:
                raise ValueError("artifact_digest_mismatch")
            artifact_ok = digest == expected_artifact_sha256
        if spec.get("kind") == "docker":
            namespace_path = spec.get("namespace_artifact_path")
            expected_namespace_hash = spec.get("namespace_artifact_sha256")
            if role not in ("agent", "executor"):
                raise ValueError("namespace_role_invalid")
            script = "app.py" if role == "agent" else "executor.py"
            if namespace_path != f"/proc/{pid}/root/app/{script}":
                raise ValueError("namespace_artifact_path_invalid")
            if not isinstance(expected_namespace_hash, str) or not HEX64.fullmatch(expected_namespace_hash):
                raise ValueError("namespace_artifact_hash_required")
            argv = bytes(expected_cmdline).split(b"\x00")
            if len(argv) != 2 or argv[1] not in (script.encode(), ("/app/" + script).encode()):
                raise ValueError("namespace_artifact_not_on_cmdline")
            if argv[1] == script.encode() and os.readlink(f"/proc/{pid}/cwd") != "/app":
                raise ValueError("namespace_workdir_mismatch")
            path = verify_trusted_artifact_path(Path(namespace_path))
            if file_sha256(path) != expected_namespace_hash:
                raise ValueError("namespace_artifact_digest_mismatch")
            if identity_reader(pid).get("cmdline_exact") != found_cmd:
                raise ValueError("namespace_process_changed")
            artifact_ok = True
        deploy_generation = spec.get("deploy_generation")
        if expected_deploy_generation is not None:
            if not isinstance(expected_deploy_generation, str) or not expected_deploy_generation:
                raise ValueError("deploy_generation_required")
            if deploy_generation != expected_deploy_generation:
                raise ValueError("deploy_generation_mismatch")
        elif deploy_generation is not None:
            if not isinstance(deploy_generation, str) or len(deploy_generation) > 128:
                raise ValueError("deploy_generation_invalid")
        rows.append(
            {
                "role": role,
                **{k: v for k, v in observed.items() if k != "cmdline_exact"},
                "cmdline_exact_ok": True,
                "interpreter_ok": True,
                "uid_ok": expected_uid is None or observed.get("uid") == expected_uid,
                "artifact_ok": artifact_ok,
                "deploy_generation": deploy_generation,
            }
        )
    if set(roles) != {"agent", "executor"}:
        raise ValueError("agent_and_executor_required")
    return {"processes": rows, "identity_beyond_cmdline": True}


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
    headers = {}
    # SEC-16 F-01: detailed /ready posture requires administrator Bearer when available.
    from urllib.parse import urlparse as _urlparse

    path = _urlparse(url).path
    if path.rstrip("/").endswith("/ready"):
        token = os.environ.get("INFRAOPS_INTEGRATION_ADMIN_TOKEN") or ""
        if isinstance(token, str) and len(token) >= 32:
            headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=timeout) as resp:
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
            if len(rows) > 1:
                return {"ok": False, "reason": "ambiguous_resolver_settings"}
            if len(rows) == 0:
                # Post-deploy V2.37 readiness requires initialized settings; empty is not ambiguous.
                return {"ok": False, "reason": "resolver_settings_empty"}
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
    artifact_paths: dict | None = None,
    expected_artifact_hashes: dict | None = None,
    process_specs: list | None = None,
    process_identity_reader=read_process_identity,
    discover_processes: bool = False,
    proc_root: Path | None = None,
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
    state_payload: dict | None = None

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
                # PR12-AUD-001: engaged stop is compatible with install, but must
                # never mask untrusted DB, unresolved claims, or inconsistent ready.
                trusted = ready.get("trusted_database")
                unresolved = ready.get("unresolved_claims")
                if type(trusted) is not bool:
                    checks["ready_endpoint"] = {"status": "FAIL", "error": "trusted_database_not_bool"}
                    checks["stop_state_valid"] = {"status": "FAIL", "error": "ready_payload_incomplete"}
                elif trusted is not True:
                    checks["ready_endpoint"] = {"status": "FAIL", "error": "untrusted_database"}
                    checks["stop_state_valid"] = {"status": "PASS", "emergency_stop": True}
                elif type(unresolved) is not int or unresolved < 0:
                    checks["ready_endpoint"] = {"status": "FAIL", "error": "unresolved_claims_invalid"}
                    checks["stop_state_valid"] = {"status": "PASS", "emergency_stop": True}
                elif unresolved > 0:
                    checks["ready_endpoint"] = {
                        "status": "FAIL",
                        "error": "unresolved_claims",
                        "count": unresolved,
                    }
                    checks["stop_state_valid"] = {"status": "PASS", "emergency_stop": True}
                elif ready.get("ready") is True:
                    checks["ready_endpoint"] = {"status": "FAIL", "error": "stop_ready_inconsistent"}
                    checks["stop_state_valid"] = {"status": "FAIL", "error": "stop_ready_inconsistent"}
                else:
                    checks["ready_endpoint"] = {
                        "status": "PASS",
                        "ready": False,
                        "unified_stop_active": True,
                        "trusted_database": True,
                        "unresolved_claims": unresolved,
                        "note": "stop_engaged_compatible_with_software_install",
                    }
                    checks["emergency_stop_clear"] = {"status": "FAIL", "source": "ready"}
                    checks["stop_state_valid"] = {"status": "PASS", "emergency_stop": True}
            elif ready.get("ready") is not True or rcode != 200:
                checks["ready_endpoint"] = {"status": "FAIL", "error": rerr or f"http_{rcode}"}
            else:
                # Even on ready=True, refuse incomplete identity fields when present-required.
                trusted = ready.get("trusted_database")
                unresolved = ready.get("unresolved_claims")
                if trusted is not None and trusted is not True:
                    checks["ready_endpoint"] = {"status": "FAIL", "error": "untrusted_database"}
                elif unresolved is not None and (type(unresolved) is not int or unresolved < 0):
                    checks["ready_endpoint"] = {"status": "FAIL", "error": "unresolved_claims_invalid"}
                elif type(unresolved) is int and unresolved > 0:
                    checks["ready_endpoint"] = {
                        "status": "FAIL",
                        "error": "unresolved_claims",
                        "count": unresolved,
                    }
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
            if not isinstance(state, dict):
                raise ValueError("state_not_object")
            state_payload = state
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

    # PR11-AUD-009: installed artifact digests (HTTP 200 is not identity).
    hash_source = expected_artifact_hashes
    if hash_source is None and isinstance(state_payload, dict):
        maybe = state_payload.get("hashes")
        if isinstance(maybe, dict):
            hash_source = maybe
    artifact_required = "installed_artifact_hashes" in MANDATORY_BY_SCOPE[scope]
    if artifact_paths is not None or hash_source is not None or artifact_required:
        try:
            detail = verify_installed_artifact_hashes(
                artifact_paths=artifact_paths or {},
                expected_hashes=hash_source or {},
            )
            checks["installed_artifact_hashes"] = {"status": "PASS", **detail}
        except Exception as exc:
            checks["installed_artifact_hashes"] = {
                "status": "FAIL" if artifact_required else "NOT_CONFIGURED",
                "error": str(exc) or type(exc).__name__,
            }

    process_required = "running_process_identity" in MANDATORY_BY_SCOPE[scope]
    discovery_detail = None
    identity_reader = process_identity_reader
    if proc_root is not None and process_identity_reader is read_process_identity:
        identity_reader = lambda pid: read_process_identity(pid, proc_root=proc_root)
    if discover_processes:
        if process_specs is not None:
            checks["running_process_identity"] = {
                "status": "FAIL",
                "error": "process_specs_and_discover_conflict",
            }
        else:
            try:
                paths = artifact_paths if isinstance(artifact_paths, dict) else {}
                process_specs = discover_running_processes(
                    agent_path=str(paths.get("agent_path") or ""),
                    executor_path=str(paths.get("executor_path") or ""),
                    proc_root=proc_root,
                    identity_reader=(
                        None
                        if process_identity_reader is read_process_identity
                        else process_identity_reader
                    ),
                )
                discovery_detail = {"discovered": True, "count": len(process_specs)}
            except Exception as exc:
                checks["running_process_identity"] = {
                    "status": "FAIL" if process_required else "NOT_CONFIGURED",
                    "error": str(exc) or type(exc).__name__,
                    "discovered": False,
                }
                process_specs = None
    if "running_process_identity" not in checks and (process_specs is not None or process_required):
        try:
            detail = verify_running_process_identity(
                process_specs=process_specs or [],
                identity_reader=identity_reader,
            )
            if discovery_detail:
                detail = {**detail, **discovery_detail}
            checks["running_process_identity"] = {"status": "PASS", **detail}
        except Exception as exc:
            checks["running_process_identity"] = {
                "status": "FAIL" if process_required else "NOT_CONFIGURED",
                "error": str(exc) or type(exc).__name__,
            }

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
    parser.add_argument("--agent-path", default="", help="Installed app.py path for AUD-009")
    parser.add_argument("--executor-path", default="", help="Installed executor.py path for AUD-009")
    parser.add_argument(
        "--process-spec",
        action="append",
        default=[],
        help="JSON object: {\"pid\":N,\"exe\":\"/path\",\"cmdline_argv\":[\"...\"]}",
    )
    parser.add_argument(
        "--discover-processes",
        action="store_true",
        help="Scan /proc for agent/executor matching --agent-path/--executor-path (fail-closed)",
    )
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
    if args.discover_processes and args.process_spec:
        parser.error("use either --process-spec or --discover-processes, not both")
    if args.discover_processes and (not args.agent_path or not args.executor_path):
        parser.error("--discover-processes requires --agent-path and --executor-path")
    artifact_paths = None
    if args.agent_path or args.executor_path:
        artifact_paths = {"agent_path": args.agent_path, "executor_path": args.executor_path}
    process_specs = None
    if args.process_spec:
        process_specs = [json.loads(raw) for raw in args.process_spec]
    report = evaluate(
        health_url=args.health_url,
        ready_url=args.ready_url or None,
        expected_version=args.expected_version or None,
        expected_commit=args.expected_commit or None,
        database=args.database or None,
        state_path=args.state_path or None,
        scope=args.scope,
        artifact_paths=artifact_paths,
        process_specs=process_specs,
        discover_processes=bool(args.discover_processes),
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report.get("decision") == "GO" else 1


if __name__ == "__main__":
    raise SystemExit(main())
