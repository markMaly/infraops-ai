#!/usr/bin/env python3
"""Mandatory V2.38.1 production-container E2E (real agent_main HTTP — not import-safe).

Operator P0 acceptance: launch the remount image under the production security
profile, start ``resolver.bootstrap.agent_main`` (Handler serve + workers), and
exercise UI/API/CF/SQLite/executor RPC/E-Stop/backup surfaces. Never overwrites
Exact ``f98a2ed9``. Never enables physical writes, never clears E-Stop, never
NUC-applies.

When ``INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E=1`` (CI), missing Docker or a
skipped real-server path is a hard failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXACT_FROZEN = "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
IMAGE_TAG = "infraops-ai:2.38.1-remount"
AGENT_CTR = "v2381-prod-e2e-agent"
EXEC_CTR = "v2381-prod-e2e-executor"
AGENT_UID = 10001
FIXTURE_SQL = ROOT / "tests" / "fixtures" / "v2381" / "anonymized_v237_agent.sql"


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


def _seed_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    with sqlite3.connect(str(path)) as db:
        db.executescript(FIXTURE_SQL.read_text(encoding="utf-8"))
        db.commit()
    os.chmod(path, 0o600)
    try:
        os.chown(path, AGENT_UID, AGENT_UID)
    except PermissionError:
        subprocess.run(
            ["sudo", "chown", f"{AGENT_UID}:{AGENT_UID}", str(path)],
            check=False,
        )


def _rm_ctr(name: str) -> None:
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def _exec_py(container: str, code: str, timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["docker", "exec", container, "python", "-c", code],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _wait_agent_listening(timeout: float = 90.0) -> tuple[bool, str]:
    deadline = time.time() + timeout
    logs = ""
    while time.time() < deadline:
        proc = subprocess.run(
            ["docker", "logs", AGENT_CTR],
            capture_output=True,
            text=True,
            timeout=30,
        )
        logs = (proc.stdout or "") + (proc.stderr or "")
        if "agent_listening" in logs:
            return True, logs[-4000:]
        inspect = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", AGENT_CTR],
            capture_output=True,
            text=True,
        )
        if inspect.stdout.strip() != "true":
            return False, logs[-4000:]
        time.sleep(0.5)
    return False, logs[-4000:]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--image-tag", default=IMAGE_TAG)
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Reuse an already-built --image-tag (still runs real HTTP E2E).",
    )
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
        "emergency_stop_cleared": False,
        "nuc_apply": False,
        "auto_deploy": False,
        "production_go": False,
        "operator_signoff_required": True,
        "required_by_ci": required,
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

    if not _docker_ok():
        report["skipped"] = True
        report["error"] = "docker_unavailable"
        if required:
            return _write(1)
        return _write(0)

    sys.path.insert(0, str(ROOT))
    from scripts import v2381_package_remount as remount

    with tempfile.TemporaryDirectory(prefix="v2381-prod-e2e-") as tmp:
        tmp_path = Path(tmp)
        data_dir = tmp_path / "data"
        sock_dir = tmp_path / "sock"
        secret_dir = tmp_path / "secrets"
        data_dir.mkdir()
        sock_dir.mkdir()
        secret_dir.mkdir()
        os.chmod(data_dir, 0o777)
        os.chmod(sock_dir, 0o777)
        db_host = data_dir / "history.db"
        _seed_db(db_host)
        (secret_dir / "openai").write_text("ci-fixture\n", encoding="utf-8")
        os.chmod(secret_dir / "openai", 0o600)
        try:
            os.chown(secret_dir / "openai", AGENT_UID, AGENT_UID)
        except PermissionError:
            subprocess.run(
                ["sudo", "chown", f"{AGENT_UID}:{AGENT_UID}", str(secret_dir / "openai")],
                check=False,
            )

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
                report["error"] = "build_failed"
                return _write(1)
        else:
            report["checks"]["docker_build"] = {"skipped_reuse_tag": True, "ok": True}

        inspect = subprocess.run(
            ["docker", "image", "inspect", args.image_tag, "--format", "{{.Id}}"],
            capture_output=True,
            text=True,
        )
        if inspect.returncode != 0:
            report["error"] = "image_missing"
            return _write(1)
        image_id = inspect.stdout.strip()
        report["image_id"] = image_id
        if image_id == EXACT_FROZEN:
            report["error"] = "refuses_exact_f98a2ed9_overwrite"
            report["overwrites_f98a2ed9"] = True
            return _write(1)

        _rm_ctr(AGENT_CTR)
        _rm_ctr(EXEC_CTR)

        # Production security profile: shadow, no physical writes, E-Stop fixture on,
        # non-root UID, loopback bind inside the container (probe via docker exec).
        agent_run = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                AGENT_CTR,
                "--user",
                f"{AGENT_UID}:{AGENT_UID}",
                "-e",
                "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
                "-e",
                "INFRAOPS_OPERATING_MODE=shadow",
                "-e",
                "JARVIS_HTTP_BIND=127.0.0.1",
                "-e",
                "INFRAOPS_AGENT_HTTP_PORT=8090",
                "-e",
                "INFRAOPS_AGENT_DATABASE=/data/history.db",
                "-e",
                "INFRAOPS_AGENT_STOP_DATABASE=/data/history.db",
                "-e",
                f"INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}",
                "-e",
                "INFRAOPS_V2381_RUNTIME_DIR=/app/runtime",
                "-e",
                "OPENAI_MODEL=gpt-test",
                "-v",
                f"{data_dir}:/data",
                "-v",
                f"{secret_dir}:/run/secrets:ro",
                args.image_tag,
                "-m",
                "resolver.bootstrap.agent_main",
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
        }
        if agent_run.returncode != 0:
            report["error"] = "agent_main_launch_failed"
            return _write(1)

        listening, logs = _wait_agent_listening()
        report["checks"]["agent_listening"] = {"ok": listening, "logs_tail": logs[-2000:]}
        (evidence_dir / "prod-container-agent.log").write_text(logs, encoding="utf-8")
        if not listening:
            report["error"] = "agent_main_not_listening"
            _rm_ctr(AGENT_CTR)
            return _write(1)

        report["real_agent_main"] = True
        report["real_http_server"] = True

        # HTTP probes from inside the container (loopback production bind).
        probe_code = r"""
import json, urllib.request, urllib.error
results = {}
def get(path):
    try:
        with urllib.request.urlopen('http://127.0.0.1:8090'+path, timeout=5) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')
for path in ('/health', '/ready', '/', '/v1/cloudflare/enrollment', '/metrics/workers', '/auth/session'):
    code, body = get(path)
    results[path] = {'status': code, 'body_prefix': body[:400]}
print(json.dumps(results))
"""
        probe = _exec_py(AGENT_CTR, probe_code, timeout=60)
        report["checks"]["http_probes"] = {
            "returncode": probe.returncode,
            "stderr": (probe.stderr or "")[-500:],
        }
        if probe.returncode != 0:
            report["error"] = "http_probe_exec_failed"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        probes = json.loads(probe.stdout)
        report["checks"]["http_probes"]["paths"] = probes
        health = json.loads(probes["/health"]["body_prefix"])
        if probes["/health"]["status"] != 200 or health.get("status") != "ok":
            report["error"] = "health_not_ok"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        if health.get("version") != "2.38.1":
            report["error"] = "health_version_mismatch"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        if len(probes["/"]["body_prefix"]) < 50 or probes["/"]["status"] != 200:
            report["error"] = "ui_root_missing"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        # Sensitive /metrics/workers must not be open success under production profile.
        if probes["/metrics/workers"]["status"] == 200:
            report["error"] = "sensitive_metrics_workers_open"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        # CF enrollment must respond (fail-closed is OK).
        if probes["/v1/cloudflare/enrollment"]["status"] not in (200, 401, 403, 503):
            report["error"] = "cf_enrollment_unreachable"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        report["checks"]["ui_api_cf"] = {"ok": True}

        # SQLite fixture + E-Stop still engaged on disk.
        with sqlite3.connect(str(db_host)) as conn:
            tables = {
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            estop = conn.execute(
                "SELECT value FROM settings WHERE key='emergency_stop'"
            ).fetchone()
        report["checks"]["sqlite"] = {
            "tables": sorted(tables),
            "emergency_stop": estop[0] if estop else None,
            "ok": "settings" in tables and (estop is None or estop[0] in ("1", "true", "True")),
        }
        if not report["checks"]["sqlite"]["ok"]:
            report["error"] = "sqlite_estop_or_tables_missing"
            _rm_ctr(AGENT_CTR)
            return _write(1)

        # Executor propose.sock under same security profile (E-Stop blocks writes).
        sock_path = "/run/infraops/propose.sock"
        exec_run = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                EXEC_CTR,
                "--user",
                f"{AGENT_UID}:{AGENT_UID}",
                "-e",
                "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
                "-e",
                "INFRAOPS_OPERATING_MODE=shadow",
                "-e",
                "INFRAOPS_ALLOW_NONROOT_EXECUTOR=1",
                "-e",
                f"INFRAOPS_EXECUTOR_PROPOSE_SOCK={sock_path}",
                "-e",
                "INFRAOPS_AGENT_DATABASE=/data/history.db",
                "-e",
                "INFRAOPS_AGENT_STOP_DATABASE=/data/history.db",
                "-e",
                f"INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}",
                "-e",
                "INFRAOPS_V2381_RUNTIME_DIR=/app/runtime",
                "-v",
                f"{data_dir}:/data",
                "-v",
                f"{sock_dir}:/run/infraops",
                args.image_tag,
                "-m",
                "resolver.bootstrap.executor_main",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        report["checks"]["executor_launch"] = {
            "returncode": exec_run.returncode,
            "stderr": (exec_run.stderr or "")[-500:],
        }
        if exec_run.returncode != 0:
            report["error"] = "executor_launch_failed"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)

        sock_ready = False
        for _ in range(80):
            if (sock_dir / "propose.sock").exists():
                sock_ready = True
                break
            time.sleep(0.1)
        mode = None
        if sock_ready:
            mode = (sock_dir / "propose.sock").stat().st_mode & 0o777
        report["checks"]["propose_sock"] = {
            "ready": sock_ready,
            "mode": oct(mode) if mode is not None else None,
            "ok": sock_ready and mode == 0o600,
        }
        if not report["checks"]["propose_sock"]["ok"]:
            report["error"] = "propose_sock_not_ready_or_insecure"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)

        rpc_code = rf"""
import json, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect({sock_path!r})
s.sendall(b'{{"_ui":"full_auto_service_start","device":"fixture"}}\n')
raw = s.makefile('rb').readline(65536)
s.close()
print(raw.decode())
"""
        rpc = _exec_py(EXEC_CTR, rpc_code, timeout=30)
        rpc_body = (rpc.stdout or "").strip()
        report["checks"]["executor_rpc_estop"] = {
            "returncode": rpc.returncode,
            "response": rpc_body[:500],
            "stderr": (rpc.stderr or "")[-300:],
        }
        denied = False
        try:
            resp = json.loads(rpc_body)
            blob = json.dumps(resp)
            denied = (
                "emergency_stop" in blob
                or resp.get("error") == "emergency_stop_or_quarantine"
                or resp.get("status") == "blocked"
            )
        except Exception:
            denied = "emergency_stop" in rpc_body
        report["checks"]["executor_rpc_estop"]["denied"] = denied
        if rpc.returncode != 0 or not denied:
            report["error"] = "executor_rpc_did_not_honor_estop"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)

        # Backup surface: runtime exposes backup_status without device I/O.
        backup_code = r"""
import json
from pathlib import Path
info = {'daily_backups_writable': False, 'backup_status_symbol': False}
try:
  Path('/data/daily-backups').mkdir(mode=0o700, exist_ok=True)
  info['daily_backups_writable'] = Path('/data/daily-backups').is_dir()
except Exception as exc:
  info['mkdir_error'] = str(exc)
try:
  from resolver.bootstrap.runtime_loader import load_agent_runtime
  mod = load_agent_runtime(materialize_if_missing=False)
  info['backup_status_symbol'] = callable(getattr(mod, 'backup_status', None))
except Exception as exc:
  info['loader_error'] = str(exc)
print(json.dumps(info))
"""
        backup = _exec_py(AGENT_CTR, backup_code, timeout=60)
        report["checks"]["backup_surface"] = {
            "returncode": backup.returncode,
            "stdout": (backup.stdout or "")[:500],
            "stderr": (backup.stderr or "")[-300:],
        }
        try:
            bjson = json.loads(backup.stdout or "{}")
            report["checks"]["backup_surface"]["detail"] = bjson
            report["checks"]["backup_surface"]["ok"] = bool(
                backup.returncode == 0
                and bjson.get("backup_status_symbol")
                and bjson.get("daily_backups_writable")
            )
        except Exception:
            report["checks"]["backup_surface"]["ok"] = False
        if not report["checks"]["backup_surface"]["ok"]:
            report["error"] = "backup_surface_missing"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)

        report["checks"]["production_security_profile"] = {
            "physical_writes": False,
            "operating_mode": "shadow",
            "bind": "127.0.0.1",
            "uid": AGENT_UID,
            "emergency_stop_fixture": True,
            "ok": True,
        }

        _rm_ctr(EXEC_CTR)
        _rm_ctr(AGENT_CTR)

        # Fail closed if anyone marks this evidence as import-safe-only.
        if report["import_safe_only"] or report["check_import_safe_substituted"]:
            report["error"] = "import_safe_only_not_allowed"
            return _write(1)
        if not (report["real_http_server"] and report["real_agent_main"]):
            report["error"] = "real_server_evidence_missing"
            return _write(1)

        report["error"] = None
        return _write(0)


if __name__ == "__main__":
    raise SystemExit(main())
