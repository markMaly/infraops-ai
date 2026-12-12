import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from resolver.cross_site_dr import (
    CAPABILITY_KEYS,
    build_dr_attestation,
    cross_site_dr_collect,
    cross_site_dr_enrollment,
    cross_site_dr_snapshot,
    evaluate_dr_readiness,
    load_artifact_verifier,
)


class CrossSiteDrArtifactVerifierTests(unittest.TestCase):
    def setUp(self):
        self._old_lab = os.environ.get("INFRAOPS_CROSS_SITE_DR_ATTESTATION_LAB")
        if not hasattr(os, "geteuid"):
            os.environ["INFRAOPS_CROSS_SITE_DR_ATTESTATION_LAB"] = "1"

    def tearDown(self):
        if self._old_lab is None:
            os.environ.pop("INFRAOPS_CROSS_SITE_DR_ATTESTATION_LAB", None)
        else:
            os.environ["INFRAOPS_CROSS_SITE_DR_ATTESTATION_LAB"] = self._old_lab

    def plan(self):
        return cross_site_dr_enrollment([{
            "plan_id": "dr1",
            "primary_site": "bernolakovo",
            "secondary_site": "malachov",
            "capabilities": dict.fromkeys(CAPABILITY_KEYS, True),
        }])[0]

    def seed_attestation(self, root, *, artifact_id="restore-1", run_id="run-1", test_name="config_restore",
                         created=1000, body=b"dr-artifact-body", mutate=None):
        key = bytes.fromhex("ab" * 32)
        digest = hashlib.sha256(body).hexdigest()
        (root / "signers.json").write_text(
            json.dumps({"verifier_id": "dr-verifier-1", "signers": {"lab-signer": key.hex()}}),
            encoding="utf-8",
        )
        (root / (artifact_id + ".artifact")).write_bytes(body)
        manifest = build_dr_attestation(
            plan_id="dr1",
            site_id="malachov",
            run_id=run_id,
            test_name=test_name,
            test_passed=True,
            artifact_id=artifact_id,
            artifact_sha256=digest,
            created=created,
            signer_id="lab-signer",
            verifier_id="dr-verifier-1",
            key=key,
        )
        if mutate:
            mutate(manifest, root, digest, body)
        (root / (artifact_id + ".attest.json")).write_text(json.dumps(manifest), encoding="utf-8")
        if hasattr(os, "chmod"):
            try:
                os.chmod(root, 0o755)
                for name in ("signers.json", artifact_id + ".artifact", artifact_id + ".attest.json"):
                    os.chmod(root / name, 0o644)
            except OSError:
                pass
        return digest, key

    def make_tests(self, digest, names=None):
        names = names or (
            "config_restore",
            "database_restore",
            "manifest_restore",
            "remote_monitoring",
            "management_path",
            "dns_recovery",
            "control_plane_restore",
        )
        return [
            {
                "name": name,
                "isolated": True,
                "passed": True,
                "observed": 1000,
                "site_id": "malachov",
                "artifact_id": "restore-1",
                "sha256": digest,
                "run_id": "run-1",
            }
            for name in names
        ]

    def test_signed_attestation_verifies_actual_artifact_bytes(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            digest, _ = self.seed_attestation(root)
            # Per-test manifests required for binding; seed one artifact used by all names.
            key = bytes.fromhex("ab" * 32)
            for name in (
                "config_restore",
                "database_restore",
                "manifest_restore",
                "remote_monitoring",
                "management_path",
                "dns_recovery",
                "control_plane_restore",
            ):
                artifact_id = f"restore-{name}"
                body = f"body-{name}".encode()
                digest_n = hashlib.sha256(body).hexdigest()
                (root / (artifact_id + ".artifact")).write_bytes(body)
                manifest = build_dr_attestation(
                    plan_id="dr1",
                    site_id="malachov",
                    run_id="run-1",
                    test_name=name,
                    test_passed=True,
                    artifact_id=artifact_id,
                    artifact_sha256=digest_n,
                    created=1000,
                    signer_id="lab-signer",
                    verifier_id="dr-verifier-1",
                    key=key,
                )
                (root / (artifact_id + ".attest.json")).write_text(json.dumps(manifest), encoding="utf-8")
            verifier = load_artifact_verifier(str(root), now_fn=lambda: 1000)
            self.assertIsNotNone(verifier)
            tests = []
            for name in (
                "config_restore",
                "database_restore",
                "manifest_restore",
                "remote_monitoring",
                "management_path",
                "dns_recovery",
                "control_plane_restore",
            ):
                artifact_id = f"restore-{name}"
                body = f"body-{name}".encode()
                tests.append({
                    "name": name,
                    "isolated": True,
                    "passed": True,
                    "observed": 1000,
                    "site_id": "malachov",
                    "artifact_id": artifact_id,
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "run_id": "run-1",
                })
            ready = evaluate_dr_readiness(
                self.plan(),
                {"secondary_capacity_sufficient": True, "observed": 1000, "site_id": "malachov"},
                tests,
                now=1000,
                artifact_verifier=verifier,
            )
            self.assertTrue(ready["ready_for_failover"])
            self.assertTrue(all(t["verified"] for t in ready["tests"]))
            self.assertFalse(ready["failover_enabled"])

    def test_digest_marker_alone_never_verifies(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            digest = "a" * 64
            (root / "restore-1.sha256").write_text(digest, encoding="utf-8")
            (root / "signers.json").write_text(
                json.dumps({"verifier_id": "dr-verifier-1", "signers": {"lab-signer": "ab" * 32}}),
                encoding="utf-8",
            )
            verifier = load_artifact_verifier(str(root), now_fn=lambda: 1000)
            self.assertIsNotNone(verifier)
            ok = verifier(self.plan(), self.make_tests(digest, names=["config_restore"])[0])
            self.assertFalse(ok)

    def test_wrong_bindings_and_tampered_artifact_fail(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            digest, key = self.seed_attestation(root)
            verifier = load_artifact_verifier(str(root), now_fn=lambda: 1000)
            base = self.make_tests(digest, names=["config_restore"])[0]
            self.assertTrue(verifier(self.plan(), base))
            # Replay of the same nonce/manifest must fail closed.
            self.assertFalse(verifier(self.plan(), base))

            digest2, _ = self.seed_attestation(
                root,
                artifact_id="restore-2",
                test_name="database_restore",
                body=b"other-artifact",
            )
            verifier2 = load_artifact_verifier(str(root), now_fn=lambda: 1000)
            bad = {
                "name": "database_restore",
                "isolated": True,
                "passed": True,
                "observed": 1000,
                "site_id": "malachov",
                "artifact_id": "restore-2",
                "sha256": digest2,
                "run_id": "run-1",
            }
            self.assertTrue(verifier2(self.plan(), bad))
            # Tamper artifact bytes after enrollment.
            (root / "restore-2.artifact").write_bytes(b"tampered-bytes")
            verifier3 = load_artifact_verifier(str(root), now_fn=lambda: 1000)
            self.assertFalse(verifier3(self.plan(), bad))

            wrong_plan = dict(self.plan(), plan_id="other")
            digest3, _ = self.seed_attestation(
                root,
                artifact_id="restore-3",
                test_name="manifest_restore",
                body=b"third",
            )
            verifier4 = load_artifact_verifier(str(root), now_fn=lambda: 1000)
            sample = {
                "name": "manifest_restore",
                "isolated": True,
                "passed": True,
                "observed": 1000,
                "site_id": "malachov",
                "artifact_id": "restore-3",
                "sha256": digest3,
                "run_id": "run-1",
            }
            self.assertFalse(verifier4(wrong_plan, sample))
            self.assertFalse(verifier4(self.plan(), {**sample, "run_id": "other-run"}))
            self.assertFalse(verifier4(self.plan(), {**sample, "sha256": "c" * 64}))

    def test_stale_attestation_and_missing_config(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            digest, _ = self.seed_attestation(root, created=1)
            verifier = load_artifact_verifier(str(root), now_fn=lambda: 1 + 31 * 86400)
            self.assertFalse(verifier(self.plan(), self.make_tests(digest, names=["config_restore"])[0]))
        self.assertIsNone(load_artifact_verifier(""))
        self.assertIsNone(load_artifact_verifier("/tmp/does-not-exist-dr-attest"))

    def test_snapshot_rejects_malformed_and_override_identity(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            db = Path(tmp) / "dr.db"
            plan = self.plan()
            cross_site_dr_collect(
                db,
                [plan],
                {"secondary_capacity_sufficient": True, "observed": 100, "site_id": "malachov"},
                [{"name": "restore_dry_run", "isolated": True, "passed": True, "observed": 100, "site_id": "malachov"}],
                now=100,
            )
            snap = cross_site_dr_snapshot(db, now=101)
            self.assertFalse(snap["failover_enabled"])
            self.assertEqual(snap["plans"][0]["plan_id"], "dr1")

            import sqlite3
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "UPDATE cross_site_dr_latest SET result=?",
                    (json.dumps({
                        "plan_id": "forged",
                        "observed": 999999,
                        "status": "ok",
                        "ready_for_failover": True,
                        "failover_enabled": True,
                        "authority": "root",
                        "capacity_assumed": True,
                        "capacity_observed": 100,
                        "tests": [{"observed": 100}],
                        "primary_site": "bernolakovo",
                        "secondary_site": "malachov",
                    }),),
                )
            forged = cross_site_dr_snapshot(db, now=101)["plans"][0]
            self.assertEqual(forged["plan_id"], "dr1")
            self.assertEqual(forged["observed"], 100)
            self.assertFalse(forged["failover_enabled"])
            self.assertFalse(forged["capacity_assumed"])
            self.assertEqual(forged["authority"], "none")

            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE cross_site_dr_latest SET result=?", ("{not-json",))
            self.assertEqual(cross_site_dr_snapshot(db, now=101)["plans"], [])

            self.assertEqual(
                cross_site_dr_snapshot(db, now=float("nan")),
                {"plans": [], "authority": "none", "failover_enabled": False, "capacity_assumed": False},
            )


if __name__ == "__main__":
    unittest.main()
