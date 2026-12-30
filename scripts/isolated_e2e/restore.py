"""Rehearse a real application database restore in a private directory."""
import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from resolver.application.use_cases.disaster_recovery import DisasterRecoveryService
from resolver.infrastructure.persistence.disaster_recovery_store import SqliteDisasterRecoveryStore
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus

ROOT = Path(__file__).resolve().parents[2]


def application_smoke_available():
    secret = Path("/run/secrets/openai")
    if os.name != "posix" or not secret.is_file():
        return False
    info = secret.stat()
    return (info.st_uid == os.geteuid() and info.st_mode & 0o077 == 0
            and secret.read_text(encoding="utf-8").strip() == "ci-fixture")


def _http_json(url):
    try:
        response = urllib.request.urlopen(url, timeout=2)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        return response.status, json.loads(response.read(65536))


def _application_smoke(database, runtime_dir, config_path):
    if not application_smoke_available():
        raise RuntimeError("isolated_agent_runtime_fixture_unavailable")
    configuration = json.loads(Path(config_path).read_text(encoding="utf-8"))
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    work = Path(runtime_dir).parent
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(work),
        "TMPDIR": str(work),
        "PYTHONPATH": str(ROOT),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONUNBUFFERED": "1",
        "INFRAOPS_DEPLOYMENT": "test",
        "INFRAOPS_STAGING": "1",
        "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
        "INFRAOPS_EVENT_BUS_DB": str(database),
        "INFRAOPS_DB": str(database),
        "INFRAOPS_OPERATOR_CONFIG_DB": str(database),
        "INFRAOPS_AGENT_DATABASE": str(database),
        "INFRAOPS_AGENT_STOP_DATABASE": str(database),
        "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
        "INFRAOPS_AGENT_HTTP_PORT": str(port),
        "INFRAOPS_AGENT_STOP_FILE": str(work / "absent-stop"),
        "INFRAOPS_EXECUTOR_STOP_FILE": str(work / "absent-executor-stop"),
        "INFRAOPS_EVENT_BUS_DISPATCHER": "0",
        "INFRAOPS_V2381_RUNTIME_DIR": str(runtime_dir),
        "INFRAOPS_DEPLOYED_COMMIT": "0" * 40,
        "OPENAI_MODEL": configuration["OPENAI_MODEL"],
        "JARVIS_HTTP_BIND": "127.0.0.1",
    }
    serve = "\n".join((
        "from http.server import ThreadingHTTPServer",
        "from resolver.bootstrap.agent_main import build_container",
        "from resolver.bootstrap.agent_handler import bind_runtime_container, resolve_handler",
        "import os",
        "container = build_container()",
        "if not container.ok: raise RuntimeError('isolated_container_not_ready')",
        "if container.event_bus is not None:",
        "    result = container.event_bus_tick(drain=True, publish=True)",
        "    if result.get('physical_writes'): raise RuntimeError('physical_writes_forbidden')",
        "bind_runtime_container(container)",
        "server = ThreadingHTTPServer(('127.0.0.1', int(os.environ['INFRAOPS_AGENT_HTTP_PORT'])), resolve_handler())",
        "print('isolated_application_ready', flush=True)",
        "server.serve_forever()",
    ))
    log_path = work / "isolated-agent.log"
    with log_path.open("wb") as log:
        os.chmod(log_path, 0o600)
        process = subprocess.Popen(
            [sys.executable, "-c", serve], cwd=ROOT, env=env,
            stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            deadline = time.monotonic() + 45
            health = api = None
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError("isolated_agent_exited:" + log_path.read_text(encoding="utf-8", errors="replace")[-2000:])
                try:
                    health = _http_json(f"http://127.0.0.1:{port}/health")
                    if health[0] == 200:
                        break
                except (OSError, ValueError):
                    time.sleep(0.1)
            if not health or health[0] != 200 or health[1].get("status") != "ok" or health[1].get("version") != "2.38.1":
                raise RuntimeError("isolated_agent_health_failed")
            if Path(database).is_file():
                os.chmod(database, 0o600)
            api = _http_json(f"http://127.0.0.1:{port}/ready")
            if (api[0] not in (200, 503) or type(api[1].get("ready")) is not bool
                    or (api[0] == 200) != api[1]["ready"]):
                raise RuntimeError("isolated_agent_ready_api_invalid")
            return {"health_status": health[0], "health_version": health[1]["version"],
                    "api_status": api[0], "api_ready": api[1]["ready"],
                    "physical_writes": False, "production_go": False}
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


def _schema_signature(database, tables):
    with closing(sqlite3.connect(Path(database).as_uri() + "?mode=ro", uri=True)) as db:
        return {
            table: tuple(tuple(row) for row in db.execute(f"PRAGMA table_info({table})"))
            for table in sorted(tables)
        }


def _seed_recovery_history(database, now):
    with closing(sqlite3.connect(database)) as db, db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        required = {"resolver_settings", "resolver_cases", "resolver_episodes", "resolver_journal",
                    "resolver_outcomes", "incidents", "recovery_reservations", "infra_events", "bus_outbox"}
        from resolver.recovery_orchestration import recovery_reservation_schema
        recovery_reservation_schema(db)
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= tables:
            raise RuntimeError("agent_database_schema_incomplete:" + ",".join(sorted(required - tables)))
        settings = {"emergency_stop": False, "auto_mode": "safe", "ai_mode": "offline"}
        db.execute("INSERT OR REPLACE INTO resolver_settings(id,data) VALUES(1,?)",
                   (json.dumps(settings, sort_keys=True),))
        event = json.dumps({"status": "resolved", "source": "isolated_restore_fixture"}, sort_keys=True)
        db.execute("INSERT OR REPLACE INTO incidents(id,event,state,created,updated,session,report,proposal) VALUES(?,?,?,?,?,?,?,?)",
                   ("dr-history-fixture", event, "resolved", now, now, "dr-fixture", "verified", ""))
        db.execute("INSERT OR REPLACE INTO resolver_cases VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                   ("dr-history-fixture", "dr-fingerprint", "resolved", 1, 1, None,
                    now, now, now, "resolved", now, "Verified historical incident"))
        db.execute("INSERT OR REPLACE INTO resolver_episodes VALUES(?,?,?,?,?,?)",
                   ("dr-history-fixture", 1, "dr-fingerprint", now, now, "resolved"))
        db.execute("INSERT INTO resolver_journal(incident,ts,phase,data) VALUES(?,?,?,?)",
                   ("dr-history-fixture", now, "resolved", json.dumps({"verified": True})))
        if "resolver_jira_outbox" in tables:
            db.execute("INSERT OR IGNORE INTO resolver_jira_outbox(incident,generation,fingerprint,outcome,created) VALUES(?,?,?,?,?)",
                       ("dr-history-fixture", 1, "dr-fingerprint", "resolved", now))


def _atomic_write(path, content):
    path = Path(path)
    temporary = path.with_name(path.name + ".restore-tmp")
    with temporary.open("xb") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def rehearse(now):
    if not application_smoke_available():
        raise RuntimeError("isolated_agent_runtime_fixture_unavailable")
    from scripts.runtime_dependencies import restore_runtime_configs
    from scripts.sqlite_backup import online_backup, stage_recovery, verify_backup
    from scripts.sqlite_recovery_prepare import prepare_recovery

    with TemporaryDirectory(prefix="infraops-dr-acceptance-") as directory:
        root = Path(directory)
        database = root / "agent.sqlite"
        runtime_dir = root / "runtime"
        runtime_dir.mkdir(mode=0o700)
        config_source = root / "source-config.json"
        config_source.write_text(json.dumps({"INFRAOPS_DEPLOYMENT": "test", "OPENAI_MODEL": "gpt-test"}), encoding="utf-8")
        config_source.chmod(0o600)
        initial = _application_smoke(database, runtime_dir, config_source)
        database.chmod(0o600)
        _seed_recovery_history(database, now)

        store = SqliteEventStore(database)
        bus = SqliteEventBus(database, event_store=store, worker_id="isolated-dr-fixture", auto_recover_on_start=False)
        event = infrastructure_event(type="discovery.observation", source="isolated_dr_restore",
                                     subject="dr-fixture", observed_at=now, idempotency_key="dr-fixture-event")
        publication = bus.publish(event)
        if not publication.get("ok") or not publication.get("atomic"):
            raise RuntimeError("isolated_event_outbox_seed_failed")
        event_id = str(event["event_id"])

        ledger = root / "dr-ledger.sqlite"
        svc = DisasterRecoveryService(SqliteDisasterRecoveryStore(ledger))
        artifact_time = time.time()
        backup_dir = root / "backup"
        backup_dir.mkdir(mode=0o700)
        backup = backup_dir / "agent.sqlite"
        digest = online_backup(database, backup)
        if verify_backup(backup, digest) != digest:
            raise RuntimeError("isolated_backup_integrity_failed")
        required_schema = {"infra_events", "bus_outbox", "resolver_settings", "resolver_cases", "resolver_episodes", "incidents"}
        schema_before = _schema_signature(backup, required_schema)
        data = backup.read_bytes()
        artifact = svc.record_hashed_backup(artifact_id="lab-db", source_label="agent.sqlite",
                                            content=data, manifest=b'{"format":"sqlite"}', now=now)
        reserve = svc.record_hashed_backup(artifact_id="reserve", source_label="agent.sqlite",
                                           content=data, manifest=b'{"format":"sqlite"}', now=now)
        if (svc.verify_backup_integrity(artifact_id=artifact.artifact_id, content=data[:-1],
                                        expected_manifest_sha256=artifact.manifest_sha256, now=now).status != "tampered"
                or svc.verify_backup_integrity(artifact_id=reserve.artifact_id, content=data,
                                               expected_manifest_sha256=reserve.manifest_sha256, now=now).status != "verified"):
            raise RuntimeError("isolated_backup_tamper_check_failed")

        config_backup = backup_dir / "runtime-config-0.bak"
        config_backup.write_bytes(config_source.read_bytes())
        config_backup.chmod(0o600)
        restore_dir = root / "recovery"
        restore_dir.mkdir(mode=0o700)
        interrupted = restore_dir / "interrupted.sqlite"
        from scripts import sqlite_backup
        real_link = os.link
        def interrupt_publication(source, destination):
            if Path(destination) == interrupted:
                raise OSError("injected_restore_interruption")
            return real_link(source, destination)
        restore_started = time.monotonic()
        with patch.object(sqlite_backup.os, "link", side_effect=interrupt_publication):
            try:
                prepare_recovery(backup, interrupted, digest)
            except OSError as exc:
                if str(exc) != "injected_restore_interruption":
                    raise
            else:
                raise RuntimeError("restore_interruption_not_injected")
        if interrupted.exists() or verify_backup(backup, digest) != digest:
            raise RuntimeError("interrupted_restore_damaged_verified_state")

        prior = restore_dir / "previous-verified.sqlite"
        stage_recovery(backup, prior, digest)
        rollback_probe = _application_smoke(prior, runtime_dir, config_source)
        if rollback_probe["health_status"] != 200:
            raise RuntimeError("verified_rollback_health_failed")
        recovered = restore_dir / "agent-restored.sqlite"
        preparation = prepare_recovery(backup, recovered, digest)
        if verify_backup(recovered, preparation["sha256"]) != preparation["sha256"]:
            raise RuntimeError("recovered_database_integrity_failed")
        with closing(sqlite3.connect(recovered.as_uri() + "?mode=ro", uri=True)) as restored:
            if restored.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise RuntimeError("recovered_database_integrity_check_failed")
            tables = {row[0] for row in restored.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not required_schema <= tables or _schema_signature(recovered, required_schema) != schema_before:
                raise RuntimeError("recovered_database_schema_incompatible")
            settings_row = restored.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            settings = json.loads(settings_row[0]) if settings_row else {}
            if settings.get("emergency_stop") is not True or settings.get("auto_mode") != "safe":
                raise RuntimeError("recovered_emergency_stop_not_enforced")
            incident = restored.execute("SELECT state FROM incidents WHERE id='dr-history-fixture'").fetchone()
            event_row = restored.execute("SELECT event_id FROM infra_events WHERE event_id=?", (event_id,)).fetchone()
            outbox_row = restored.execute("SELECT event_id FROM bus_outbox WHERE event_id=?", (event_id,)).fetchone()
            if incident != ("resolved",) or event_row != (event_id,) or outbox_row != (event_id,):
                raise RuntimeError("recovered_history_or_event_outbox_missing")

        restored_config = restore_dir / "runtime-config.json"
        restored_config.write_text("{}", encoding="utf-8")
        restored_config.chmod(0o600)
        config_result = restore_runtime_configs(
            backup_dir, [restored_config], run=lambda *args, **kwargs: b"", atomic_write=_atomic_write,
        )
        if config_result["restored"] != [str(restored_config)] or json.loads(restored_config.read_text(encoding="utf-8")) != json.loads(config_source.read_text(encoding="utf-8")):
            raise RuntimeError("isolated_runtime_configuration_restore_failed")

        application = _application_smoke(recovered, runtime_dir, restored_config)
        if application["health_status"] != 200 or application["api_status"] not in (200, 503):
            raise RuntimeError("restored_application_api_health_failed")
        if application["api_ready"]:
            raise RuntimeError("recovered_emergency_stop_not_enforced")
        with closing(sqlite3.connect(recovered)) as recovered_db:
            if recovered_db.execute("SELECT event_id FROM infra_events WHERE event_id=?", (event_id,)).fetchone() != (event_id,):
                raise RuntimeError("restored_event_missing_after_startup")
            if recovered_db.execute("SELECT id FROM incidents WHERE id='dr-history-fixture'").fetchone() != ("dr-history-fixture",):
                raise RuntimeError("restored_incident_history_missing_after_startup")

        rehearsal = svc.run_isolated_restore_rehearsal(
            artifact_id=reserve.artifact_id, content=data,
            expected_content_sha256=reserve.content_sha256,
            evidence_ids=(reserve.artifact_id, event_id), now=now,
        )
        report = rehearsal.report
        rows = SqliteDisasterRecoveryStore(ledger).list_rehearsals()
        if (not rehearsal.staging_removed or rehearsal.verified_content_sha256 != reserve.content_sha256
                or rehearsal.production_paths_touched or rehearsal.production_authorized
                or rehearsal.services_started or not rows or rows[0].report_sha256 != report.report_sha256
                or not report.staged_privately or report.production_paths_touched or report.services_started):
            raise RuntimeError("durable_restore_rehearsal_record_invalid")
        return {
            "rehearsal_id": report.rehearsal_id,
            "sqlite_integrity_check": True,
            "schema_compatible": True,
            "event_store_recovered": True,
            "outbox_recovered": True,
            "incident_history_preserved": True,
            "configuration_restored": True,
            "application_started_isolated": True,
            "health_status": application["health_status"],
            "baseline_health_status": initial["health_status"],
            "baseline_api_status": initial["api_status"],
            "api_status": application["api_status"],
            "api_ready": application["api_ready"],
            "emergency_stop_fail_closed": True,
            "interrupted_restore_recovered": True,
            "rollback_to_verified_state": True,
            "rpo_seconds": max(0.0, time.time() - artifact_time),
            "rto_seconds": max(0.0, time.monotonic() - restore_started),
            "production_paths_touched": False,
            "production_authorized": False,
            "physical_writes": False,
            "release_pass": False,
            "production_go": False,
        }
