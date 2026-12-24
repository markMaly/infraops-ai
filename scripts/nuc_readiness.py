#!/usr/bin/env python3
"""NUC observation only. The storage subcommand writes one anonymous scratch file."""
import argparse
import base64
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import shutil
import sqlite3
import ssl
import stat
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

MONITORING = ("grafana", "prometheus", "loki")
DEVICES = ("mikrotik", "starlink", "teltonika", "fibaro")
MIB = 1024 ** 2


def require(value):
    if not value:
        raise ValueError("check_failed")


def private_json(path):
    path = Path(path)
    st = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISREG(st.st_mode)
            and st.st_uid == os.geteuid() and st.st_nlink == 1 and not st.st_mode & 0o077)
    data = json.loads(path.read_text())
    require(isinstance(data, dict))
    return data


def database(path):
    path = Path(path)
    def snapshot():
        st = path.lstat()
        require(path.is_absolute() and path.resolve() == path and stat.S_ISREG(st.st_mode)
                and st.st_size >= 512)
        for suffix in ("-wal", "-journal"):
            other = Path(str(path) + suffix)
            require(not other.is_symlink() and (not other.exists() or other.stat().st_size == 0))
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns

    before = snapshot()
    # immutable prevents SQLite from creating or changing shared memory sidecars.
    # Refuse a live journal rather than silently ignoring uncheckpointed data.
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA query_only=ON")
        deadline = time.monotonic() + 120
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
        require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)])
        require(db.execute("PRAGMA foreign_key_check").fetchone() is None)
        tables = db.execute("SELECT count(*) FROM sqlite_master WHERE type='table'").fetchone()[0]
        require(tables > 0)
    require(before == snapshot())
    return {"tables": tables, "bytes": before[2]}


def backup(cfg):
    path = Path(cfg["backup"])
    require(not path.samefile(cfg["database"]))
    age = time.time() - path.stat().st_mtime
    require(0 <= age <= 86400)
    result = database(path)
    with path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == cfg["backup_sha256"])
    return dict(result, age_hours=round(age / 3600, 2))


def validate_payload(name, body, expected=None):
    if name == "loki":
        return body.strip() == b"ready"
    data = json.loads(body)
    if not isinstance(data, dict):
        return False
    if name == "grafana":
        return data.get("database") == "ok" and bool(data.get("version"))
    if name == "prometheus":
        return data.get("status") == "success" and bool(data.get("data", {}).get("version"))
    if name == "mikrotik":
        return bool(expected and data.get("board-name") == expected and data.get("version")
                    and data.get("uptime"))
    if name == "fibaro":
        return bool(expected and data.get("serialNumber") == expected and data.get("softVersion"))
    # Existing read-only WAN health exporters. A 200 or cached success is insufficient.
    stamp = data.get("observed_at")
    return (name in ("starlink", "teltonika") and bool(expected)
            and data.get("device_id") == expected and data.get("status") == "healthy"
            and type(stamp) in (float, int) and -5 <= time.time() - stamp <= 180)


def probe(name, settings):
    url = urlsplit(settings["url"])
    require(url.hostname and url.username is None and not url.fragment and not url.query)
    require(url.scheme == "https" or (url.scheme == "http" and url.hostname in ("127.0.0.1", "::1")))
    endpoints = {"mikrotik": "/rest/system/resource", "fibaro": "/api/settings/info",
                 "grafana": "/api/health", "prometheus": "/api/v1/status/buildinfo", "loki": "/ready"}
    require(url.path.startswith("/") and not url.path.startswith("//"))
    if name in endpoints:
        require(url.path == endpoints[name])
    headers = {"Accept": "application/json, text/plain"}
    if "token" in settings:
        require(settings["token"] and url.scheme == "https")
        headers["Authorization"] = "Bearer " + settings["token"]
    elif "username" in settings:
        require(settings["username"] and settings["password"] and url.scheme == "https")
        raw = (settings["username"] + ":" + settings["password"]).encode()
        headers["Authorization"] = "Basic " + base64.b64encode(raw).decode()
    if url.scheme == "https":
        ctx = ssl.create_default_context(cafile=settings.get("ca_file"))
        conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=5, context=ctx)
    else:
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=5)
    with closing(conn):
        conn.request("GET", url.path, headers=headers)
        response = conn.getresponse()
        require(response.status == 200)
        body = response.read(262145)
        require(len(body) <= 262144 and validate_payload(name, body, settings.get("expected")))
    return {"method": "GET", "tls": url.scheme == "https"}


def resources(cfg):
    values = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("MemTotal", "MemAvailable"):
            values[key] = int(value.split()[0]) // 1024
    cpus = len(os.sched_getaffinity(0))
    free = shutil.disk_usage(Path(cfg["database"]).parent).free // MIB
    require(cpus >= 1 and values["MemAvailable"] >= 512 and free >= 2048)
    return dict(values, cpu_count=cpus, load_1min=os.getloadavg()[0], free_mib=free)


def configuration(cfg):
    prod = private_json(cfg["production_config"])
    deploy = private_json(cfg["deploy_config"])
    require(prod["operating_mode"] in ("shadow", "observe_only"))
    require(prod["freeze"]["physical_writes"] is True)
    require(prod["freeze"]["production_registries_must_remain_empty"] is True)
    require(cfg["database"] in deploy["database_paths"])
    require(bool(deploy["start_commands"]) and bool(deploy["stop_commands"]))
    return {"mode": prod["operating_mode"], "deploy_freeze": prod["freeze"]["nuc_deploy"]}


def command(*args):
    return subprocess.check_output(args, timeout=10, stderr=subprocess.DEVNULL,
                                   env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/"}).decode().strip()


def docker(cfg):
    args = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
    version = command(*args, "version", "--format", "{{.Server.Version}}")
    state = command(*args, "inspect", "--type", "container", "--format",
                    "{{.State.Running}} {{.Image}}", "--", cfg["agent_container"])
    running, image = state.split()
    require(version and running == "true" and image.startswith("sha256:"))
    return {"version": version, "running_image": image}


def network():
    routes = json.loads(command("/usr/sbin/ip", "-j", "route", "show", "default"))
    require(any(row.get("dev") for row in routes))
    return {"default_routes": len(routes)}


def storage(cfg):
    folder = Path(cfg["scratch"])
    st = folder.lstat()
    require(folder.is_absolute() and folder.resolve() == folder and stat.S_ISDIR(st.st_mode)
            and st.st_uid == os.geteuid() and not st.st_mode & 0o077)
    require(st.st_dev == Path(cfg["database"]).stat().st_dev and shutil.disk_usage(folder).free >= 2048*MIB)
    samples = []
    digest = hashlib.sha256()
    with tempfile.TemporaryFile(dir=folder, buffering=0) as stream:
        for _ in range(32):
            block = os.urandom(MIB)
            digest.update(block)
            start = time.monotonic()
            require(stream.write(block) == MIB)
            os.fsync(stream.fileno())
            samples.append((time.monotonic() - start) * 1000)
        stream.seek(0)
        require(hashlib.file_digest(stream, "sha256").digest() == digest.digest())
    return {"mib": 32, "write_fsync_p95_ms": round(sorted(samples)[30], 2),
            "write_fsync_max_ms": round(max(samples), 2), "readback_verified": True}


def run(mode, cfg):
    checks = {}
    if mode == "preflight":
        checks.update(resources=lambda: resources(cfg), docker=lambda: docker(cfg), network=network,
                      configuration=lambda: configuration(cfg), database=lambda: database(cfg["database"]),
                      backup=lambda: backup(cfg))
    if mode == "storage":
        checks["storage"] = lambda: storage(cfg)
    else:
        for name in MONITORING + (DEVICES if mode == "live" else ()):
            checks[name] = lambda name=name: probe(name, cfg["services"][name])
    results = {}
    for name, check in checks.items():
        try:
            results[name] = dict(check(), ok=True)
        except Exception as exc:
            results[name] = {"ok": False, "error": type(exc).__name__}
    return {"ok": all(row["ok"] for row in results.values()), "checks": results,
            "production_go": False, "physical_writes": False, "scratch_write": mode == "storage"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["preflight", "storage", "live"])
    parser.add_argument("--config", type=Path, default=Path("/root/infraops-readiness.json"))
    args = parser.parse_args()
    try:
        result = run(args.mode, private_json(args.config))
    except Exception as exc:
        result = {"ok": False, "production_go": False, "error": type(exc).__name__}
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["ok"] else 1)
