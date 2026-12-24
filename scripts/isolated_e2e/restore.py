"""Rehearse a SQLite restore in a private, disposable directory."""
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from resolver.application.use_cases.disaster_recovery import DisasterRecoveryService
from resolver.infrastructure.persistence.disaster_recovery_store import SqliteDisasterRecoveryStore


def rehearse(now):
    with TemporaryDirectory() as directory:
        root = Path(directory)
        ledger = root / "dr.sqlite"
        svc = DisasterRecoveryService(SqliteDisasterRecoveryStore(ledger))
        with closing(sqlite3.connect(":memory:")) as src, closing(sqlite3.connect(root / "backup")) as dst:
            src.execute("CREATE TABLE rehearsal (stamp REAL)")
            src.execute("INSERT INTO rehearsal VALUES (?)", (now,))
            src.commit()
            src.backup(dst)
        data = (root / "backup").read_bytes()
        artifact = svc.record_hashed_backup(artifact_id="lab-db", source_label="lab.sqlite",
            content=data, manifest=b'{"format":"sqlite"}', now=now)
        # A quarantined artifact stays quarantined. Restore a distinct, intact copy.
        reserve = svc.record_hashed_backup(artifact_id="reserve", source_label="lab-reserve.sqlite",
            content=data, manifest=b'{"format":"sqlite"}', now=now)
        def verify(artifact, payload):
            return svc.verify_backup_integrity(artifact_id=artifact.artifact_id, content=payload,
                expected_manifest_sha256=artifact.manifest_sha256, now=now).status
        if verify(artifact, data[:-1]) != "tampered" or verify(reserve, data) != "verified":
            return None
        stage = root / "staged.sqlite"
        stage.write_bytes(data)
        with closing(sqlite3.connect(stage.as_uri() + "?mode=ro", uri=True)) as restored:
            if restored.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                return None
            if restored.execute("SELECT stamp FROM rehearsal").fetchall() != [(now,)]:
                return None
        rehearsal = svc.run_isolated_restore_rehearsal(
            artifact_id=reserve.artifact_id, content=stage.read_bytes(),
            expected_content_sha256=reserve.content_sha256,
            evidence_ids=(reserve.artifact_id,), now=now,
        )
        if (not rehearsal.staging_removed or rehearsal.staged_bytes != len(data)
                or rehearsal.verified_content_sha256 != reserve.content_sha256
                or rehearsal.production_paths_touched or rehearsal.production_authorized
                or rehearsal.services_started):
            return None
        report = rehearsal.report
        rows = SqliteDisasterRecoveryStore(ledger).list_rehearsals()
        if (not rows or rows[0].report_sha256 != report.report_sha256 or not report.staged_privately
                or report.production_paths_touched or report.services_started):
            return None
        return dict(rehearsal_id=report.rehearsal_id, corruption_rejected=True, restored_rows=1)
