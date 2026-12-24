"""Non-production fixtures only. No signing material persisted."""
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import nuc_readiness as checks
import nuc_install
import nuc_release
import nuc_rollback
import operator_release_approval
import trusted_release_provenance as trust
from sqlite_backup import online_backup, stage_recovery


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "agent.db"
        db = sqlite3.connect(self.db)
        db.execute("CREATE TABLE observed(id INTEGER PRIMARY KEY)")
        db.execute("INSERT INTO observed VALUES (1)")
        db.commit()
        db.close()

    def test_read_only_integrity_and_verified_restore(self):
        snapshot = self.db.read_bytes()
        files = set(self.root.iterdir())
        self.assertEqual(checks.database(self.db)["tables"], 1)
        self.assertEqual(set(self.root.iterdir()), files)
        other = self.root / "backup"
        digest = online_backup(self.db, other)
        cfg = {"database": self.db, "backup": other, "backup_sha256": digest}
        self.assertEqual(checks.backup(cfg)["tables"], 1)
        restored = self.root / "recovery"
        stage_recovery(other, restored, digest)
        self.assertEqual(checks.database(restored)["tables"], 1)
        self.assertEqual(self.db.read_bytes(), snapshot)
        with self.assertRaises(ValueError):
            checks.backup(dict(cfg, backup_sha256="0"*64))
        with self.assertRaises(ValueError):
            checks.backup(dict(cfg, backup=self.db))

    def test_active_journal_and_symlinks_refused(self):
        wal = self.root / "agent.db-wal"
        wal.write_bytes(b"busy")
        with self.assertRaises(ValueError):
            checks.database(self.db)
        link = self.root / "link"
        link.symlink_to(self.db)
        with self.assertRaises(ValueError):
            checks.database(link)
        self.assertEqual(wal.read_bytes(), b"busy")

    def test_storage_never_touches_existing_files(self):
        before = self.db.read_bytes()
        with patch.object(checks.shutil, "disk_usage", return_value=Mock(free=4*1024**3)):
            result = checks.run("storage", {"scratch": self.root, "database": self.db})
        self.assertTrue(result["ok"], result)
        self.assertFalse(result["production_go"])
        self.assertEqual(list(self.root.iterdir()), [self.db])
        self.assertEqual(before, self.db.read_bytes())

    def test_malformed_endpoint_no_request(self):
        with patch.object(checks.http.client, "HTTPConnection") as conn:
            for url in ("http://remote.invalid/ready", "http://127.0.0.1/stop",
                        "http://user@127.0.0.1/ready", "http://127.0.0.1/ready?stop=1"):
                with self.assertRaises(ValueError):
                    checks.probe("loki", {"url": url})
            conn.assert_not_called()

    def test_live_requires_all_seven_and_redacts_errors(self):
        with patch.object(checks, "probe", side_effect=ValueError("sensitive")):
            result = checks.run("live", {"services": {k: {} for k in checks.MONITORING + checks.DEVICES}})
        self.assertEqual(len(result["checks"]), 7)
        self.assertFalse(result["ok"])
        self.assertNotIn("sensitive", json.dumps(result))

    def test_read_only_get_and_no_redirects(self):
        with patch.object(checks.http.client, "HTTPConnection") as constructor:
            response = constructor.return_value.getresponse.return_value
            response.status = 302
            with self.assertRaises(ValueError):
                checks.probe("loki", {"url": "http://127.0.0.1:3100/ready"})
            constructor.return_value.request.assert_called_once_with(
                "GET", "/ready", headers={"Accept": "application/json, text/plain"})

    def test_service_contracts_and_freshness(self):
        for name, row in {
            "prometheus": {"status": "success", "data": {"version": "3"}},
            "grafana": {"database": "ok", "version": "11"},
            "mikrotik": {"board-name": "test", "version": "7", "uptime": "1d"},
            "fibaro": {"serialNumber": "test", "softVersion": "5"},
            "starlink": {"status": "healthy", "observed_at": time.time(), "device_id": "test"},
            "teltonika": {"status": "healthy", "observed_at": time.time(), "device_id": "test"},
        }.items():
            self.assertTrue(checks.validate_payload(name, json.dumps(row), "test"), name)
            self.assertFalse(checks.validate_payload(name, b'{"ok":true}', "test"))
        self.assertTrue(checks.validate_payload("loki", b"ready\n"))
        for stamp in (0, True, time.time()+60):
            self.assertFalse(checks.validate_payload("starlink", json.dumps(
                dict(status="healthy", observed_at=stamp, device_id="test")), "test"))


class OperatorTests(unittest.TestCase):
    def test_no_unattended_install(self):
        with self.assertRaisesRegex(ValueError, "interactive"):
            nuc_install.require_manual_release({}, {}, interactive=False)

    def test_release_ref_failure_precedes_network(self):
        with self.assertRaisesRegex(ValueError, "main_push"):
            nuc_release.verify_build({"workflow_identity": {"ref": "refs/pull/55/merge"}},
                                     "a"*40, "b"*40, "", {}, ci=True)

    def test_registration_rejects_reuse(self):
        with patch.object(nuc_release, "public_pin", return_value="duplicate"):
            with self.assertRaisesRegex(ValueError, "independent_keys"):
                nuc_release.register(Path("/invalid"), 30)

    def test_approval_scope_signature_and_target(self):
        key = Ed25519PrivateKey.generate()
        build = dict(source_sha="a"*40, git_tree_sha="b"*40, image_id="sha256:"+"c"*64,
                     content_sha256="d"*64)
        acc = dict(content_sha256="e"*64)
        approval = nuc_release.approve(build, acc, key, "fixture-only")
        def verify(target, doc):
            return operator_release_approval.verify_operator_approval(
                doc, provenance=build, acceptance=acc, target=target,
                operator_keys={trust.public_key_raw_b64(key)})[0]
        self.assertTrue(verify("fixture-only", approval))
        self.assertFalse(verify("other", approval))
        self.assertFalse(verify("fixture-only", dict(approval, physical_writes=True)))
        with patch.object(time, "time", return_value=approval["expires_at"]):
            self.assertFalse(verify("fixture-only", approval))

    def test_rollback_denies_unknown_backup_before_host_access(self):
        with patch.object(nuc_rollback.os, "geteuid", return_value=0), patch.object(
            sys.stdin, "isatty", return_value=True
        ), patch.dict("os.environ", {}, clear=True), patch.object(nuc_rollback.deploy, "load_config") as load:
            with self.assertRaisesRegex(ValueError, "invalid_backup"):
                nuc_rollback.rollback(Path("/invalid"), "../escape", "0"*64)
            load.assert_not_called()

    def test_denial_never_imports_image(self):
        import hashlib
        digest = hashlib.sha256(b"fixture").hexdigest()
        build = dict(agent_sha256=digest, executor_sha256=digest)
        expected = dict(target=nuc_install.socket.gethostname(), source_sha="a"*40,
                        git_tree_sha="b"*40, image_id="sha256:"+"c"*64)
        run = Mock()
        with patch.object(nuc_install, "private_path", side_effect=lambda path: path), \
                patch.object(trust, "load_pinned_trust_roots", return_value={"operator": set()}), \
                patch.object(nuc_install, "read", side_effect=[build, {}, {}, expected]), \
                patch.object(nuc_install, "verify_build"), patch.object(nuc_install, "verify_acceptance"), \
                patch.object(nuc_install, "verify_and_consume", return_value=(False, "denied", None)):
            with self.assertRaisesRegex(ValueError, "denied"):
                nuc_install.prepare({}, {"commit": "a"*40},
                                    dict(agent_path=b"fixture", executor_path=b"fixture"),
                                    tree="b"*40, run=run)
        run.assert_not_called()

    def test_endorsement_preserves_original_ci_payload(self):
        key = Ed25519PrivateKey.generate()
        def sign(data):
            return trust.sign_document(data, key, key_source="ephemeral_ci")
        remount = sign({"image_id": "fixture"})
        original = sign({"remount_provenance": remount, "source_sha": "a"*40})
        inner = dict(remount, original_ci=remount, key_source="operator_custodian")
        outer = dict(original, original_ci=original, remount_provenance=inner,
                     key_source="operator_custodian")
        nuc_release.verify_endorsement(outer)
        for doc in (dict(outer, source_sha="b"*40),
                    dict(outer, remount_provenance=dict(inner, image_id="different"))):
            with self.assertRaisesRegex(ValueError, "ci_payload_changed"):
                nuc_release.verify_endorsement(doc)
