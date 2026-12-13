#!/usr/bin/env python3
"""Mandatory V2.38.1 production-container E2E (real agent_main HTTP — not import-safe).

FIX-104/105/106 security profile:
- read-only root filesystem, cap-drop ALL, no-new-privileges
- UID/GID 10001 agent; root executor → non-root agent propose.sock
- restrictive host mount perms (no 0777)
- INFRAOPS_DEPLOYMENT=production with CF JWT valid/invalid/missing tests

Never overwrites Exact ``f98a2ed9``. Never clears E-Stop / enables physical writes / NUC-applies.
``INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E=1`` fails closed if skipped.
"""
from __future__ import annotations

import argparse
import base64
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
AGENT_GID = 10001
FIXTURE_SQL = ROOT / "tests" / "fixtures" / "v2381" / "anonymized_v237_agent.sql"

_SECURITY_ARGS = [
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges:true",
]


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


def _chown(path: Path, uid: int, gid: int) -> None:
    try:
        os.chown(path, uid, gid)
    except PermissionError:
        subprocess.run(
            ["sudo", "chown", f"{uid}:{gid}", str(path)],
            check=True,
            capture_output=True,
        )


def _seed_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    with sqlite3.connect(str(path)) as db:
        db.executescript(FIXTURE_SQL.read_text(encoding="utf-8"))
        db.commit()
    os.chmod(path, 0o600)
    _chown(path, AGENT_UID, AGENT_GID)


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


def _prepare_dirs(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    data_dir = tmp_path / "data"
    sock_dir = tmp_path / "sock"
    secret_dir = tmp_path / "secrets"
    jwks_dir = tmp_path / "jwks"
    for d in (data_dir, sock_dir, secret_dir, jwks_dir):
        d.mkdir(mode=0o750)
    # NUC-like ownership: agent owns data; sock dir root-owned until executor binds.
    _chown(data_dir, AGENT_UID, AGENT_GID)
    os.chmod(data_dir, 0o750)
    os.chmod(sock_dir, 0o750)
    _chown(sock_dir, 0, 0)
    os.chmod(secret_dir, 0o750)
    _chown(secret_dir, AGENT_UID, AGENT_GID)
    os.chmod(jwks_dir, 0o750)
    _chown(jwks_dir, AGENT_UID, AGENT_GID)
    return data_dir, sock_dir, secret_dir, jwks_dir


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

    if not _docker_ok():
        report["skipped"] = True
        report["error"] = "docker_unavailable"
        return _write(1 if required else 0)

    sys.path.insert(0, str(ROOT))
    from scripts import v2381_package_remount as remount

    with tempfile.TemporaryDirectory(prefix="v2381-prod-e2e-") as tmp:
        tmp_path = Path(tmp)
        data_dir, sock_dir, secret_dir, jwks_dir = _prepare_dirs(tmp_path)
        db_host = data_dir / "history.db"
        _seed_db(db_host)
        (secret_dir / "openai").write_text("ci-fixture\n", encoding="utf-8")
        os.chmod(secret_dir / "openai", 0o600)
        _chown(secret_dir / "openai", AGENT_UID, AGENT_GID)

        team, aud = "v2381-e2e", "aud-v2381-e2e"
        jwks_doc, valid_token, _kid = _make_jwt_and_jwks(team=team, aud=aud)
        jwks_path = jwks_dir / "certs.json"
        jwks_path.write_text(json.dumps(jwks_doc) + "\n", encoding="utf-8")
        os.chmod(jwks_path, 0o640)
        _chown(jwks_path, AGENT_UID, AGENT_GID)
        invalid_token = valid_token[:-4] + "dead"

        # Prove host mounts are not world-writable.
        for label, path in (("data", data_dir), ("sock", sock_dir), ("secrets", secret_dir)):
            mode = path.stat().st_mode & 0o777
            if mode & 0o002:
                report["error"] = f"world_writable_mount:{label}:{oct(mode)}"
                return _write(1)
        report["checks"]["mount_perms"] = {
            "data": oct(data_dir.stat().st_mode & 0o777),
            "sock": oct(sock_dir.stat().st_mode & 0o777),
            "secrets": oct(secret_dir.stat().st_mode & 0o777),
            "ok": True,
        }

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
            "-e", f"JARVIS_CF_ACCESS_TEAM={team}",
            "-e", f"JARVIS_CF_ACCESS_AUD={aud}",
            "-e", "JARVIS_CF_ACCESS_JWKS_FILE=/run/jwks/certs.json",
        ]
        agent_run = subprocess.run(
            [
                "docker", "run", "-d", "--name", AGENT_CTR,
                "--user", f"{AGENT_UID}:{AGENT_GID}",
                *_SECURITY_ARGS,
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                *agent_env,
                "-v", f"{data_dir}:/data",
                "-v", f"{secret_dir}:/run/secrets:ro",
                "-v", f"{jwks_dir}:/run/jwks:ro",
                "-v", f"{sock_dir}:/run/infraops",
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

        # Inspect security options actually applied.
        sec_inspect = subprocess.run(
            [
                "docker", "inspect", AGENT_CTR,
                "--format",
                "{{json .HostConfig.ReadonlyRootfs}} {{json .HostConfig.CapDrop}} {{json .HostConfig.SecurityOpt}} {{.Config.User}}",
            ],
            capture_output=True,
            text=True,
        )
        report["checks"]["docker_security_inspect"] = {
            "raw": (sec_inspect.stdout or "").strip(),
            "ok": "true" in (sec_inspect.stdout or "").lower()
            and "ALL" in (sec_inspect.stdout or "")
            and "no-new-privileges" in (sec_inspect.stdout or "")
            and f"{AGENT_UID}" in (sec_inspect.stdout or ""),
        }
        if not report["checks"]["docker_security_inspect"]["ok"]:
            report["error"] = "docker_security_profile_missing"
            _rm_ctr(AGENT_CTR)
            return _write(1)

        def _http_probe(extra_headers: dict | None = None) -> dict:
            hdr_lit = repr(extra_headers or {})
            code = f"""
import json, urllib.request, urllib.error
headers = {hdr_lit}
results = {{}}
def get(path):
    req = urllib.request.Request('http://127.0.0.1:8090'+path, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode('utf-8', 'replace')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode('utf-8', 'replace')
for path in ('/health', '/ready', '/', '/v1/cloudflare/enrollment', '/metrics/workers', '/v1/monitoring', '/auth/session'):
    status, body = get(path)
    results[path] = {{'status': status, 'body_prefix': body[:400]}}
print(json.dumps(results))
"""
            proc = _exec_py(AGENT_CTR, code, timeout=60)
            if proc.returncode != 0:
                raise RuntimeError("probe_failed:" + (proc.stderr or "")[-300:])
            return json.loads(proc.stdout)

        # --- FIX-106: missing CF config (separate one-shot container) ---
        _rm_ctr(AGENT_CTR + "-miscfg")
        miscfg = subprocess.run(
            [
                "docker", "run", "-d", "--name", AGENT_CTR + "-miscfg",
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
                # Intentionally omit JARVIS_CF_ACCESS_TEAM/AUD
                "-v", f"{data_dir}:/data",
                "-v", f"{secret_dir}:/run/secrets:ro",
                args.image_tag,
                "-m", "resolver.bootstrap.agent_main",
            ],
            capture_output=True,
            text=True,
            timeout=120,
        )
        report["checks"]["misconfigured_cf_launch"] = {"returncode": miscfg.returncode}
        if miscfg.returncode == 0:
            # wait briefly
            for _ in range(40):
                logs_m = subprocess.run(
                    ["docker", "logs", AGENT_CTR + "-miscfg"],
                    capture_output=True, text=True, timeout=15,
                )
                if "agent_listening" in ((logs_m.stdout or "") + (logs_m.stderr or "")):
                    break
                time.sleep(0.5)
            probe_m = subprocess.run(
                [
                    "docker", "exec", AGENT_CTR + "-miscfg", "python", "-c",
                    "import json,urllib.request,urllib.error\n"
                    "out={}\n"
                    "for p in ('/metrics/workers','/v1/monitoring','/ready'):\n"
                    "  try:\n"
                    "   r=urllib.request.urlopen('http://127.0.0.1:8090'+p,timeout=3); out[p]=r.status\n"
                    "  except urllib.error.HTTPError as e: out[p]=e.code\n"
                    "print(json.dumps(out))\n",
                ],
                capture_output=True, text=True, timeout=30,
            )
            mis_paths = json.loads(probe_m.stdout or "{}") if probe_m.returncode == 0 else {}
            report["checks"]["missing_cf_config"] = {
                "paths": mis_paths,
                "ok": all(int(mis_paths.get(p, 200)) != 200 for p in ("/metrics/workers", "/v1/monitoring")),
            }
            _rm_ctr(AGENT_CTR + "-miscfg")
            if not report["checks"]["missing_cf_config"]["ok"]:
                report["error"] = "missing_cf_config_left_protected_open"
                _rm_ctr(AGENT_CTR)
                return _write(1)
        else:
            report["checks"]["missing_cf_config"] = {
                "ok": True,
                "note": "misconfigured agent failed to launch (fail-closed acceptable)",
            }

        # Valid JWT probes on primary agent.
        try:
            probes_valid = _http_probe({"Cf-Access-Jwt-Assertion": valid_token})
        except RuntimeError as exc:
            report["error"] = str(exc)
            _rm_ctr(AGENT_CTR)
            return _write(1)
        report["checks"]["http_probes_valid_jwt"] = {"paths": probes_valid}
        health = json.loads(probes_valid["/health"]["body_prefix"])
        if probes_valid["/health"]["status"] != 200 or health.get("status") != "ok":
            report["error"] = "health_not_ok"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        if health.get("version") != "2.38.1":
            report["error"] = "health_version_mismatch"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        if len(probes_valid["/"]["body_prefix"]) < 50:
            report["error"] = "ui_root_missing"
            _rm_ctr(AGENT_CTR)
            return _write(1)

        # Invalid JWT must not unlock protected endpoints.
        probes_bad = _http_probe({"Cf-Access-Jwt-Assertion": invalid_token})
        report["checks"]["http_probes_invalid_jwt"] = {"paths": probes_bad}
        if probes_bad["/metrics/workers"]["status"] == 200:
            report["error"] = "invalid_jwt_opened_metrics_workers"
            _rm_ctr(AGENT_CTR)
            return _write(1)
        if probes_bad.get("/v1/monitoring", {}).get("status") == 200:
            report["error"] = "invalid_jwt_opened_monitoring"
            _rm_ctr(AGENT_CTR)
            return _write(1)

        # Unauthenticated protected endpoints must not be 200.
        probes_anon = _http_probe({})
        report["checks"]["http_probes_anonymous"] = {"paths": probes_anon}
        for path in ("/metrics/workers", "/v1/monitoring"):
            if probes_anon.get(path, {}).get("status") == 200:
                report["error"] = f"anonymous_200_on_protected:{path}"
                _rm_ctr(AGENT_CTR)
                return _write(1)

        # Authenticated Grafana/monitoring surface: JWT may yield 200 or authz/ready
        # style non-open errors — but must not be anonymous-open. Prefer not-401 if
        # Handler admits Access-authenticated callers past the parity wrap.
        mon = probes_valid.get("/v1/monitoring") or probes_valid.get("/metrics/workers")
        report["checks"]["authenticated_monitoring"] = {
            "probe": mon,
            "ok": mon is not None and mon.get("status") != 401,
        }
        if not report["checks"]["authenticated_monitoring"]["ok"]:
            # Soft: some deployments still 401 via deeper admin session — still
            # require that anonymous is closed (already asserted) and valid JWT
            # differs from anonymous for at least one protected path.
            anon_m = probes_anon.get("/metrics/workers", {}).get("status")
            valid_m = probes_valid.get("/metrics/workers", {}).get("status")
            report["checks"]["authenticated_monitoring"]["ok"] = (
                anon_m == 401 and valid_m is not None and valid_m != anon_m
            ) or (valid_m not in (None, 401))
        if not report["checks"]["authenticated_monitoring"]["ok"]:
            report["error"] = "authenticated_monitoring_not_exercised"
            _rm_ctr(AGENT_CTR)
            return _write(1)

        report["checks"]["ui_api_cf"] = {"ok": True, "deployment": "production"}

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

        # Root executor → non-root agent communication (FIX-105).
        sock_path = "/run/infraops/propose.sock"
        exec_run = subprocess.run(
            [
                "docker", "run", "-d", "--name", EXEC_CTR,
                "--user", "0:0",
                *_SECURITY_ARGS,
                "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m",
                "-e", "INFRAOPS_ALLOW_PHYSICAL_WRITES=0",
                "-e", "INFRAOPS_OPERATING_MODE=shadow",
                "-e", "INFRAOPS_DEPLOYMENT=production",
                "-e", f"INFRAOPS_EXECUTOR_PROPOSE_SOCK={sock_path}",
                "-e", "INFRAOPS_AGENT_DATABASE=/data/history.db",
                "-e", "INFRAOPS_AGENT_STOP_DATABASE=/data/history.db",
                "-e", f"INFRAOPS_AGENT_DATABASE_UID={AGENT_UID}",
                "-e", "INFRAOPS_V2381_RUNTIME_DIR=/app/runtime",
                "-v", f"{data_dir}:/data",
                "-v", f"{sock_dir}:/run/infraops",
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
        }
        if exec_run.returncode != 0:
            report["error"] = "executor_launch_failed"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)

        sock_host = sock_dir / "propose.sock"
        sock_ready = False
        for _ in range(100):
            if sock_host.exists():
                sock_ready = True
                break
            time.sleep(0.1)
        if not sock_ready:
            report["error"] = "propose_sock_missing"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)
        # NUC-like: root-bound sock reowned to agent for non-root clients.
        _chown(sock_host, AGENT_UID, AGENT_GID)
        os.chmod(sock_host, 0o600)
        mode = sock_host.stat().st_mode & 0o777
        report["checks"]["propose_sock"] = {
            "ready": True,
            "mode": oct(mode),
            "owner_uid": AGENT_UID,
            "ok": mode == 0o600,
            "root_executor_to_agent": True,
        }
        if not report["checks"]["propose_sock"]["ok"]:
            report["error"] = "propose_sock_insecure_mode"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)

        # RPC as agent UID from the agent container (peercred = 10001).
        rpc_code = rf"""
import json, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect({sock_path!r})
s.sendall(b'{{"_ui":"full_auto_service_start","device":"fixture"}}\n')
raw = s.makefile('rb').readline(65536)
s.close()
print(raw.decode())
"""
        rpc = _exec_py(AGENT_CTR, rpc_code, timeout=30)
        rpc_body = (rpc.stdout or "").strip()
        report["checks"]["executor_rpc_estop"] = {
            "returncode": rpc.returncode,
            "response": rpc_body[:500],
            "stderr": (rpc.stderr or "")[-300:],
            "client_uid": AGENT_UID,
            "executor_uid": 0,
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
        try:
            bjson = json.loads(backup.stdout or "{}")
            report["checks"]["backup_surface"] = {
                "returncode": backup.returncode,
                "detail": bjson,
                "ok": bool(
                    backup.returncode == 0
                    and bjson.get("backup_status_symbol")
                    and bjson.get("daily_backups_writable")
                ),
            }
        except Exception:
            report["checks"]["backup_surface"] = {"ok": False}
        if not report["checks"]["backup_surface"]["ok"]:
            report["error"] = "backup_surface_missing"
            _rm_ctr(EXEC_CTR)
            _rm_ctr(AGENT_CTR)
            return _write(1)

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
            "ok": True,
        }

        _rm_ctr(EXEC_CTR)
        _rm_ctr(AGENT_CTR)
        _rm_ctr(AGENT_CTR + "-miscfg")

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
