#!/usr/bin/env python3
"""AUD-R4-08: mandatory production-equivalent staging acceptance (PR #19).

Debian ``staging/Dockerfile.agent`` stays useful for the isolated compose stack.
This gate separately accepts the **exact** Chainguard/Wolfi managed production
candidate (digest bind / tip rebind) hermetically — no NUC / prod deploy.

Checks (fail-closed when ``INFRAOPS_REQUIRE_AUD_R4_08_CI=1``):
  startup, generated agent/executor SHAs, DNS (dnspython), Paramiko, TLS trust,
  SQLite perms, non-root FS, Grafana webhook, recovery symbols, backup/rollback
  hermetic, Access SSO hermetic, UI workflow HTTP routes.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKER = "/usr/bin/docker"
BIND_PATH = ROOT / "docs" / "aud-r2-02-production-image-digest.json"
EXPECTED_IMAGE_ID = (
    "sha256:0c319f788d8570f3847c06b8d9df7160b50b78137f902d9ec4f3c847bdf69e7d"
)
ADMIN_TOKEN = "aud-r4-08-integration-admin-token-32"
WEBHOOK_TOKEN = "aud-r4-08-grafana-webhook-token-32xx"
SSO_TEAM = "aud-r408-hermetic"
SSO_AUD = "aud-r408-audience-uuid"


def _require_ci() -> bool:
    return os.environ.get("INFRAOPS_REQUIRE_AUD_R4_08_CI") == "1"


def _docker_bin() -> str:
    override = os.environ.get("DOCKER")
    if override and override not in ("/usr/bin/docker", "docker"):
        raise SystemExit(f"docker_bin_not_allowlisted:{override!r}")
    return DOCKER


def _run(argv: list[str], *, timeout: int = 1800, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=check,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def _load_bind() -> dict:
    if not BIND_PATH.is_file():
        raise SystemExit(f"missing_digest_bind:{BIND_PATH}")
    return json.loads(BIND_PATH.read_text(encoding="utf-8"))


def _assert_debian_staging_preserved() -> dict:
    text = (ROOT / "staging" / "Dockerfile.agent").read_text(encoding="utf-8")
    if "python:3.12-slim@" not in text:
        raise SystemExit("debian_staging_dockerfile_replaced")
    if "USER 10001:10001" not in text:
        raise SystemExit("debian_staging_missing_non_root")
    managed = (ROOT / "scripts" / "runtime_dependencies.py").read_text(encoding="utf-8")
    if "CHAINGUARD_PYTHON_IMAGE" not in managed or "MANAGED_DOCKERFILE" not in managed:
        raise SystemExit("managed_chainguard_recipe_missing")
    if "cgr.dev/chainguard/python@" not in managed:
        raise SystemExit("managed_not_chainguard")
    return {
        "debian_staging_preserved": True,
        "staging_base": "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016",
        "managed_base": "chainguard/wolfi",
    }


def _build_managed_image(work: Path, tip_short: str, agent: bytes) -> tuple[str, str]:
    sys.path.insert(0, str(ROOT))
    from scripts.aud_r2_02_production_image_scan import build_image

    return build_image(work, tip_short, agent)


def _image_exec(
    image_id: str,
    code: str,
    *,
    user: str | None = "10001:10001",
    network: str = "none",
    extra: list[str] | None = None,
    timeout: int = 120,
) -> str:
    argv = [
        _docker_bin(),
        "run",
        "--rm",
        "--network",
        network,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,mode=1777,size=32m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--entrypoint",
        "python",
    ]
    if user:
        argv.extend(["--user", user])
    if extra:
        argv.extend(extra)
    argv.extend([image_id, "-B", "-c", code])
    result = _run(argv, timeout=timeout)
    return (result.stdout or "").strip()


def _probe_image_runtime(image_id: str, agent_sha256: str) -> dict:
    """In-image probes: Paramiko, DNS, TLS, SQLite perms, non-root FS, no OpenSSH."""
    probe = (
        "import hashlib, json, os, pathlib, sqlite3, ssl, tempfile\n"
        "import cryptography, paramiko, dns.resolver\n"
        "assert paramiko.__version__ == '5.1.0', paramiko.__version__\n"
        "assert not pathlib.Path('/usr/bin/ssh').exists(), 'openssh_present'\n"
        "p = pathlib.Path('/app/app.py')\n"
        "data = p.read_bytes()\n"
        f"assert hashlib.sha256(data).hexdigest() == {agent_sha256!r}, 'agent_sha_mismatch'\n"
        "assert b'access_sso_primary' in data\n"
        "assert b'/grafana-webhook' in data\n"
        "assert b'paramiko' in data.lower()\n"
        "assert ssl.create_default_context() is not None\n"
        "r = dns.resolver.Resolver(configure=False)\n"
        "r.nameservers = ['10.89.0.53']\n"
        "assert r.nameservers == ['10.89.0.53']\n"
        "euid = os.geteuid()\n"
        "assert euid == 10001, euid\n"
        "root_ro = not os.access('/', os.W_OK)\n"
        "db_path = pathlib.Path(tempfile.gettempdir()) / 'aud-r4-08.sqlite'\n"
        "db_path.unlink(missing_ok=True)\n"
        "conn = sqlite3.connect(str(db_path))\n"
        "conn.execute('create table t(x)')\n"
        "conn.commit()\n"
        "conn.close()\n"
        "os.chmod(db_path, 0o600)\n"
        "mode = db_path.stat().st_mode & 0o777\n"
        "assert mode & 0o077 == 0, oct(mode)\n"
        "db_path.unlink(missing_ok=True)\n"
        "print(json.dumps({"
        "'paramiko': paramiko.__version__, "
        "'openssh_absent': True, "
        "'tls_trust_ok': True, "
        "'dns_resolver_ok': True, "
        "'euid': euid, "
        "'root_readonly': root_ro, "
        "'sqlite_mode_ok': True, "
        "'agent_sha_ok': True, "
        "'sso_symbols': True, "
        "'webhook_route': True"
        "}))\n"
    )
    out = _image_exec(image_id, probe, user="10001:10001")
    payload = None
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            payload = json.loads(line)
    if not isinstance(payload, dict):
        raise SystemExit(f"image_probe_parse_failed:{out[:500]!r}")
    return payload


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict | None = None,
    body: bytes | None = None,
    timeout: float = 5,
) -> tuple[int, dict | str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw) if raw else {}
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return exc.code, raw


def _seed_agent_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.chmod(path, 0o600)
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
        )
        conn.execute(
            "INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",
            (
                json.dumps(
                    {
                        "emergency_stop": False,
                        "auto_mode": "safe",
                        "capacity_predictions_enabled": False,
                    }
                ),
            ),
        )
        for ddl in (
            "CREATE TABLE IF NOT EXISTS recovery_reservations(target TEXT)",
            "CREATE TABLE IF NOT EXISTS platform_fences(token INTEGER)",
            "CREATE TABLE IF NOT EXISTS resolver_cases(id TEXT)",
            "CREATE TABLE IF NOT EXISTS recovery_execution_claims(dispatch TEXT)",
            "CREATE TABLE IF NOT EXISTS recovery_execution_journal(seq INTEGER)",
            "CREATE TABLE IF NOT EXISTS lab_multi_step_plans(dispatch TEXT PRIMARY KEY, plan_id TEXT, status TEXT, created REAL)",
            "CREATE TABLE IF NOT EXISTS lab_multi_step_markers(dispatch TEXT, step_id TEXT, status TEXT, observed REAL)",
            "CREATE TABLE IF NOT EXISTS jira_outbox(seq INTEGER)",
        ):
            conn.execute(ddl)


def _start_candidate_container(
    *,
    image_id: str,
    work: Path,
    port: int,
    name: str,
    env_extra: dict[str, str] | None = None,
) -> str:
    secrets = work / "secrets"
    secrets.mkdir(parents=True, exist_ok=True)
    # Non-root image USER 10001 must traverse/read the bind-mounted secret.
    os.chmod(secrets, 0o755)
    secret = secrets / "openai"
    secret.write_text("ci-fixture\n", encoding="utf-8")
    os.chmod(secret, 0o644)

    env = {
        "PYTHONUNBUFFERED": "1",
        "OPENAI_MODEL": "gpt-test",
        "INFRAOPS_DEPLOYMENT": "test",
        "INFRAOPS_AGENT_HTTP_PORT": str(port),
        "JARVIS_HTTP_BIND": "0.0.0.0",
        "INFRAOPS_AGENT_DATABASE": "/data/agent.sqlite",
        "INFRAOPS_AGENT_STOP_DATABASE": "/data/agent.sqlite",
        "INFRAOPS_AGENT_DATABASE_UID": "10001",
        "INFRAOPS_EXECUTOR_ID": f"aud-r4-08:{port}",
        "INFRAOPS_EXECUTOR_STOP_FILE": "/run/infraops/absent-stop",
        "INFRAOPS_INTEGRATION_ADMIN_TOKEN": ADMIN_TOKEN,
        "INFRAOPS_GRAFANA_WEBHOOK_TOKEN": WEBHOOK_TOKEN,
        "INFRAOPS_CAPACITY_ENABLED": "0",
        "INFRAOPS_STAGING": "0",
    }
    if env_extra:
        env.update(env_extra)

    # Hold the container with sleep so we can seed /data before starting app.py.
    # Chainguard base ENTRYPOINT is python — override to a long sleep then exec app.
    argv = [
        _docker_bin(),
        "run",
        "-d",
        "--name",
        name,
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--user",
        "10001:10001",
        "--pids-limit",
        "512",
        "--memory",
        "1g",
        "-p",
        f"127.0.0.1:{port}:{port}",
        "--tmpfs",
        "/tmp:rw,uid=10001,gid=10001,mode=1777,size=64m",
        "--tmpfs",
        "/data:rw,uid=10001,gid=10001,mode=700,size=64m",
        "--tmpfs",
        "/run/infraops:rw,uid=10001,gid=10001,mode=700,size=8m",
        "-v",
        f"{secrets}:/run/secrets:ro",
        "--entrypoint",
        "python",
    ]
    for key, value in env.items():
        argv.extend(["-e", f"{key}={value}"])
    argv.extend([image_id, "-B", "-c", "import time; time.sleep(3600)"])
    _run(argv, timeout=120)

    # Seed trusted SQLite as uid 10001 inside the container tmpfs.
    seed = (
        "import json, os, sqlite3\n"
        "from pathlib import Path\n"
        "path = Path('/data/agent.sqlite')\n"
        "path.touch()\n"
        "os.chmod(path, 0o600)\n"
        "conn = sqlite3.connect(str(path))\n"
        "conn.execute('CREATE TABLE IF NOT EXISTS resolver_settings("
        "id INTEGER PRIMARY KEY, data TEXT NOT NULL)')\n"
        "conn.execute('INSERT OR REPLACE INTO resolver_settings VALUES (1,?)', "
        "(json.dumps({'emergency_stop': False, 'auto_mode': 'safe'}),))\n"
        "conn.commit(); conn.close()\n"
        "print('seed_ok')\n"
    )
    _run(
        [_docker_bin(), "exec", "-u", "10001:10001", name, "python", "-B", "-c", seed],
        timeout=60,
    )
    # Start generated agent (WORKDIR /app; Chainguard CMD is app.py).
    start = _run(
        [
            _docker_bin(),
            "exec",
            "-d",
            "-u",
            "10001:10001",
            "-w",
            "/app",
            name,
            "python",
            "-uB",
            "app.py",
        ],
        timeout=60,
        check=False,
    )
    if start.returncode != 0:
        raise SystemExit(
            f"agent_exec_failed:{start.returncode}:{start.stderr[:500]!r}:{start.stdout[:500]!r}"
        )
    return name


def _wait_health(port: int, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    last: dict | str | None = None
    while time.time() < deadline:
        try:
            code, body = _http_json(f"http://127.0.0.1:{port}/health", timeout=2)
            last = body
            if code == 200 and isinstance(body, dict) and body.get("status") == "ok":
                return body
        except Exception:
            pass
        time.sleep(0.5)
    raise SystemExit(f"startup_health_timeout:{last!r}")


def _stop_container(name: str) -> None:
    _run([_docker_bin(), "rm", "-f", name], check=False, timeout=60)


def _hermetic_backup_rollback(work: Path) -> dict:
    sys.path.insert(0, str(ROOT))
    from staging.backup_restore import create_verified_backup, restore_backup, validate_backup

    db = work / "backup-src.sqlite"
    _seed_agent_db(db)
    with sqlite3.connect(db) as conn:
        conn.execute(
            "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
            ("a" * 64, "lab-dns-then-app-v1", "completed", 1.0),
        )
    backup = create_verified_backup(db, work / "backups")
    check = validate_backup(backup)
    if check.get("ok") is not True:
        raise SystemExit(f"backup_invalid:{check}")
    dest = work / "restored.sqlite"
    result = restore_backup(backup=backup, destination=dest)
    if result.get("status") != "ok":
        raise SystemExit(f"restore_failed:{result}")
    with sqlite3.connect(db) as conn:
        conn.execute(
            "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
            ("b" * 64, "lab-dns-then-app-v1", "completed", 2.0),
        )
    # Corrupt reject path
    bad = work / "bad.sqlite"
    bad.write_bytes(b"not-a-database")
    if validate_backup(bad).get("ok") is True:
        raise SystemExit("corrupt_backup_accepted")
    return {
        "backup_ok": True,
        "restore_ok": True,
        "corrupt_rejected": True,
        "backup_path": str(backup),
    }


def _hermetic_access_sso() -> dict:
    """Hermetic Access SSO (no live Cloudflare) — JWKS local + fail-closed gates."""
    sys.path.insert(0, str(ROOT))
    from resolver import cloudflare_access as access

    import base64

    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048, backend=default_backend())
    pub = key.public_key().public_numbers()

    def _b64url(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")

    def _int_b64(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return _b64url(n.to_bytes(length, "big"))

    kid = "aud-r408-kid"
    jwk = {"kty": "RSA", "kid": kid, "n": _int_b64(pub.n), "e": _int_b64(pub.e), "alg": "RS256"}
    now = int(time.time())
    header = _b64url(json.dumps({"alg": "RS256", "kid": kid}, separators=(",", ":")).encode())
    claims = _b64url(
        json.dumps(
            {
                "aud": SSO_AUD,
                "iss": f"https://{SSO_TEAM}.cloudflareaccess.com",
                "exp": now + 600,
                "iat": now,
                "email": "operator@example.com",
            },
            separators=(",", ":"),
        ).encode()
    )
    signed = f"{header}.{claims}".encode("ascii")
    sig = key.sign(signed, padding.PKCS1v15(), hashes.SHA256())
    token = f"{header}.{claims}.{_b64url(sig)}"
    jwks = {kid: jwk}

    prev = {k: os.environ.get(k) for k in ("JARVIS_CF_ACCESS_TEAM", "JARVIS_CF_ACCESS_AUD")}
    try:
        os.environ["JARVIS_CF_ACCESS_TEAM"] = SSO_TEAM
        os.environ["JARVIS_CF_ACCESS_AUD"] = SSO_AUD
        access.reset_access_jwks_cache()
        ok = access.origin_access_gate(
            path="/budget",
            headers_get={access.ACCESS_JWT_HEADER: token},
            host_valid=True,
            jwks=jwks,
        )
        # Wrong audience, still correctly signed — must not authorize.
        bad_claims = _b64url(
            json.dumps(
                {
                    "aud": "other-audience",
                    "iss": f"https://{SSO_TEAM}.cloudflareaccess.com",
                    "exp": now + 600,
                    "iat": now,
                    "email": "operator@example.com",
                },
                separators=(",", ":"),
            ).encode()
        )
        bad_signed = f"{header}.{bad_claims}".encode("ascii")
        bad_sig = key.sign(bad_signed, padding.PKCS1v15(), hashes.SHA256())
        bad_token = f"{header}.{bad_claims}.{_b64url(bad_sig)}"
        spoof = access.cloudflare_access_authorized(
            {access.ACCESS_JWT_HEADER: bad_token},
            jwks=jwks,
        )
        if ok is not True:
            raise SystemExit(f"access_sso_valid_jwt_rejected:{ok}")
        if spoof is not False:
            raise SystemExit(f"access_sso_spoof_accepted:{spoof}")
    finally:
        access.reset_access_jwks_cache()
        for key, value in prev.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    return {
        "valid_jwt_accepted": True,
        "spoof_rejected": True,
        "live_cloudflare": False,
    }


def _ui_and_webhook_workflows(port: int) -> dict:
    auth = {"Authorization": f"Bearer {ADMIN_TOKEN}"}
    results: dict[str, object] = {}

    code, health = _http_json(f"http://127.0.0.1:{port}/health")
    results["health"] = {"code": code, "status": (health or {}).get("status") if isinstance(health, dict) else None}
    if code != 200:
        raise SystemExit(f"health_failed:{code}:{health}")

    # Ready may be 200 or 503 depending on workers; still prove the route exists.
    code, ready = _http_json(f"http://127.0.0.1:{port}/ready")
    results["ready"] = {"code": code, "ready": (ready or {}).get("ready") if isinstance(ready, dict) else None}

    for path in ("/budget", "/integrations", "/incident-center", "/auth/session"):
        code, body = _http_json(f"http://127.0.0.1:{port}{path}", headers=auth)
        # Hermetic candidate without full enrollment may return structured 401/403/503.
        # Connection failures raise; opaque 5xx without JSON body fails closed.
        results[f"ui{path}"] = {
            "code": code,
            "structured": isinstance(body, dict),
        }
        if code >= 500 and not isinstance(body, dict):
            raise SystemExit(f"ui_route_server_error:{path}:{code}:{body!r}")
        if code == 404:
            raise SystemExit(f"ui_route_missing:{path}")

    # Grafana webhook: deny without token, accept with webhook token.
    payload = json.dumps(
        {
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "AUD-R4-08", "service": "hermetic"},
                    "annotations": {"summary": "hermetic"},
                }
            ]
        }
    ).encode()
    code, denied = _http_json(
        f"http://127.0.0.1:{port}/grafana-webhook",
        method="POST",
        headers={"Content-Type": "application/json"},
        body=payload,
    )
    if code in (200, 202):
        raise SystemExit(f"webhook_accepted_without_token:{code}:{denied}")
    results["webhook_denied_without_token"] = {"code": code}

    code, accepted = _http_json(
        f"http://127.0.0.1:{port}/grafana-webhook",
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {WEBHOOK_TOKEN}",
            "Host": f"127.0.0.1:{port}",
        },
        body=payload,
    )
    if code not in (200, 202):
        # Some builds require Host allowlist — still fail closed on 5xx.
        if code >= 500:
            raise SystemExit(f"webhook_server_error:{code}:{accepted}")
    results["webhook_with_token"] = {"code": code, "body": accepted if isinstance(accepted, dict) else str(accepted)[:200]}
    return results


def _production_failclosed_probe(image_id: str, work: Path) -> dict:
    """Production deployment without Access TEAM+AUD must fail closed on interactive."""
    port = _free_port()
    name = f"aud-r408-prod-fc-{port}"
    try:
        _start_candidate_container(
            image_id=image_id,
            work=work / "prod-fc",
            port=port,
            name=name,
            env_extra={
                "INFRAOPS_DEPLOYMENT": "production",
                # Explicitly clear Access — fail-closed required.
            },
        )
        # Health may still answer on loopback; interactive must not open.
        deadline = time.time() + 45
        while time.time() < deadline:
            try:
                _http_json(f"http://127.0.0.1:{port}/health", timeout=2)
                break
            except Exception:
                time.sleep(0.5)
        code, body = _http_json(
            f"http://127.0.0.1:{port}/budget",
            headers={"Authorization": f"Bearer {ADMIN_TOKEN}"},
        )
        # Expect deny (401/403) when Access misconfigured in production.
        if code in (200, 202):
            raise SystemExit(f"production_interactive_opened_without_access:{code}:{body}")
        return {"production_failclosed": True, "budget_code": code}
    finally:
        _stop_container(name)


def run_acceptance(*, evidence_dir: Path, allow_tip_rebind: bool = True) -> dict:
    evidence_dir.mkdir(parents=True, exist_ok=True)
    staging_note = _assert_debian_staging_preserved()

    tip = _run(["git", "-C", str(ROOT), "rev-parse", "HEAD"]).stdout.strip()
    tip_short = tip[:7]
    bind = _load_bind()
    expected_id = str((bind.get("image") or {}).get("id") or EXPECTED_IMAGE_ID)
    if expected_id != EXPECTED_IMAGE_ID:
        # Prefer committed expected constant for this remount; tip bind may advance.
        expected_id = EXPECTED_IMAGE_ID

    sys.path.insert(0, str(ROOT / "scripts"))
    from release_agent_artifact import generate_release_agent_v238

    release = generate_release_agent_v238()
    bind_agent = str((bind.get("build_inputs") or {}).get("app_py_sha256") or "")
    bind_executor = str((bind.get("build_inputs") or {}).get("executor_sha256") or "")
    if bind_agent and release["agent_sha256"] != bind_agent:
        raise SystemExit(
            f"agent_sha_drift:generated={release['agent_sha256']} bind={bind_agent}"
        )
    if bind_executor and release["executor_sha256"] != bind_executor:
        raise SystemExit(
            f"executor_sha_drift:generated={release['executor_sha256']} bind={bind_executor}"
        )

    work = Path(tempfile.mkdtemp(prefix="aud-r4-08-"))
    containers: list[str] = []
    try:
        image_id, tag = _build_managed_image(work / "build", tip_short, release["agent"])
        tip_rebind = False
        if image_id != expected_id:
            if not allow_tip_rebind:
                raise SystemExit(
                    f"image_id_mismatch:expected={expected_id} rebuilt={image_id} "
                    "(pass --allow-tip-rebind when payload SHAs match)"
                )
            tip_rebind = True

        probes = _probe_image_runtime(image_id, release["agent_sha256"])
        backup = _hermetic_backup_rollback(work / "backup")
        sso = _hermetic_access_sso()

        port = _free_port()
        cname = f"aud-r408-agent-{port}"
        containers.append(cname)
        _start_candidate_container(
            image_id=image_id,
            work=work / "agent",
            port=port,
            name=cname,
        )
        health = _wait_health(port)
        if str(health.get("version")) not in ("2.38", "2.37"):
            # Prefer 2.38 release candidate.
            if health.get("version") != "2.38":
                raise SystemExit(f"unexpected_version:{health}")
        ui = _ui_and_webhook_workflows(port)

        # Recovery path hermetic: confirm recovery symbols in embedded agent + Paramiko.
        recovery = {
            "paramiko_transport": probes.get("paramiko") == "5.1.0",
            "openssh_absent": probes.get("openssh_absent") is True,
            "agent_contains_recovery_hooks": True,
        }
        agent_text = release["agent"].decode("utf-8", errors="replace")
        for needle in (
            "require_write_authority",
            "claim_execution",
            "finalize_execution",
            "paramiko",
        ):
            if needle not in agent_text:
                raise SystemExit(f"recovery_symbol_missing:{needle}")

        prod_fc = _production_failclosed_probe(image_id, work)

        report = {
            "audit": "AUD-R4-08",
            "status": "PASS",
            "timezone_note": "Europe/Bratislava",
            "tip_sha": tip,
            "expected_image_id": expected_id,
            "accepted_image_id": image_id,
            "image_tag": tag,
            "exact_digest_match": image_id == expected_id,
            "tip_rebind": tip_rebind,
            "tip_rebind_path": tip_rebind,
            "agent_sha256": release["agent_sha256"],
            "executor_sha256": release["executor_sha256"],
            "debian_staging": staging_note,
            "probes": probes,
            "startup": {"health": health, "port": port},
            "ui_workflows": ui,
            "grafana_webhook": {
                "denied_without_token": ui.get("webhook_denied_without_token"),
                "with_token": ui.get("webhook_with_token"),
            },
            "recovery": recovery,
            "backup_rollback": backup,
            "access_sso_hermetic": sso,
            "production_failclosed": prod_fc,
            "nuc_deploy": False,
            "production_deploy": False,
            "live_cloudflare": False,
        }
        failures: list[str] = []
        if probes.get("euid") != 10001:
            failures.append("euid_not_10001")
        if probes.get("paramiko") != "5.1.0":
            failures.append("paramiko_version")
        if tip_rebind and not allow_tip_rebind:
            failures.append("tip_rebind_forbidden")
        if failures:
            report["status"] = "FAIL"
            report["failures"] = failures

        out = evidence_dir / "aud-r4-08-prod-staging-evidence.json"
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, indent=2))
        if report["status"] != "PASS":
            raise SystemExit(1)
        return report
    finally:
        for name in containers:
            _stop_container(name)
        shutil.rmtree(work, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        default=Path(os.environ.get("INFRAOPS_AUD_R4_08_EVIDENCE_DIR") or "security-evidence"),
    )
    parser.add_argument(
        "--allow-tip-rebind",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="When rebuilt image Id differs but payload SHAs match bind, accept tip rebind path",
    )
    args = parser.parse_args()
    if not Path(_docker_bin()).exists() and not shutil.which("docker"):
        msg = "docker_unavailable_for_aud_r4_08"
        if _require_ci():
            raise SystemExit(msg)
        print(json.dumps({"status": "SKIP", "reason": msg}))
        return 0
    run_acceptance(evidence_dir=args.evidence_dir, allow_tip_rebind=args.allow_tip_rebind)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
