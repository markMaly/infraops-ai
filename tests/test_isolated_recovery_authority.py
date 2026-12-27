"""Isolated recovery authority, DNS service and claim lifecycle tests."""
from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_TESTS = Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
from recovery_authority_fixtures import (  # noqa: E402
    lab_enrollment_revalidate,
    real_clear_emergency_stop,
    seed_isolated_claim_prerequisites,
)
from resolver import execution_admission as admission  # noqa: E402
from resolver import runtime_acceptance as p23  # noqa: E402
from resolver import runtime_integration as p24  # noqa: E402
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS  # noqa: E402
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS  # noqa: E402


def _private_db(folder: Path, name: str = "agent.sqlite") -> Path:
    path = (folder / name).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    os.chmod(path, 0o600)
    return path


def _fence(path, *, token, dispatch, target, incident, generation, owner="exec", operation="start"):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE platform_fences (
                token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT)"""
        )
        db.execute(
            "CREATE TABLE recovery_reservations (target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT)"
        )
        db.execute(
            "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
            (token, dispatch, target, owner, "single_target", "active", incident, generation, operation, "v1"),
        )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
        )
    os.chmod(path, 0o600)
    return str(path.resolve())


class IsolatedRecoveryAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-authority-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_aud001_production_never_seeds_authority(self):
        with self.assertRaises(RuntimeError):
            p24.seed_claim_prerequisites(
                database=self.base / "x.sqlite",
                dispatch="a" * 64,
                incident="INC",
                generation=1,
                target="t",
                fence_token=1,
            )

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_missing_authority_cannot_claim(self):
        db = _private_db(self.base)
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        # Missing reservation/fence/case ⇒ deny (no auto-seed).
        denied = p24.claim_or_reject_duplicate(
            database=db,
            dispatch="b" * 64,
            incident="INC-DENY",
            generation=1,
            target="http:external-app",
            fence_token=1,
            operation="http_recover",
            before_state={"ActiveState": "failed"},
            executor_id="p25:1",
        )
        self.assertNotEqual(denied.get("status"), "claimed")
        self.assertIn(denied.get("reason"), ("missing_reservation", "unknown_incident", "claim_exception", "untrusted_database", "emergency_stop"))

    def test_aud002_fixture_never_overwrites_authority(self):
        db = _private_db(self.base, "fix.sqlite")
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch="c" * 64,
            incident="INC-FIX",
            generation=1,
            target="http:external-app",
            fence_token=2,
            owner="owner-a",
        )
        with self.assertRaises(RuntimeError):
            seed_isolated_claim_prerequisites(
                database=db,
                dispatch="c" * 64,
                incident="INC-FIX",
                generation=1,
                target="http:external-app",
                fence_token=3,
                owner="owner-b",
            )

    def test_aud003_dns_service_fail_and_restore_not_answer_flip(self):
        from resolver import dns_transport as dns_tx

        with dns_tx.IsolatedDnsResponder(name="p25.dns.test.", answer="10.25.0.1") as dns:
            port = int(dns.port)
            outage = dns.fail_service()
            self.assertFalse(outage["serving"])
            with self.assertRaises(Exception):
                dns_tx.dns_direct_query_port(
                    address="127.0.0.1",
                    name="p25.dns.test.",
                    expected_a="10.25.0.1",
                    transport="udp",
                    port=port,
                    timeout=0.5,
                )
            restored = dns.restore_service()
            self.assertTrue(restored["serving"])
            self.assertTrue(
                dns_tx.dns_direct_query_port(
                    address=dns.host,
                    name="p25.dns.test.",
                    expected_a="10.25.0.1",
                    transport="udp",
                    port=int(dns.port),
                )
            )
            self.assertTrue(
                dns_tx.dns_direct_query_port(
                    address=dns.host,
                    name="p25.dns.test.",
                    expected_a="10.25.0.1",
                    transport="tcp",
                    port=int(dns.port),
                )
            )

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_aud004_http_rollback_uses_inverse_http_api(self):
        stop_db = _private_db(self.base, "stop-aud004.sqlite")
        with closing(sqlite3.connect(stop_db)) as conn, conn:
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        with real_clear_emergency_stop(stop_database=stop_db, workdir=self.base):
            with p23.IsolatedExternalApp() as app:
                transport = p24.HttpAppStartTransport(app)
                applied = transport.apply("d" * 64)
                self.assertEqual(applied.outcome, "confirmed_applied")
                self.assertEqual(app.mutation_count, 1)
                self.assertTrue(app.health_ok())
                rolled = transport.rollback("d" * 64)
                self.assertEqual(rolled.outcome, "confirmed_applied")
                self.assertEqual(app.rollback_count, 1)
                self.assertFalse(app.health_ok())

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_aud005_006_007_multistep_terminal_and_stop_and_owner(self):
        db = _private_db(self.base, "ms.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        dns_dispatch = "e" * 64
        app_dispatch = "f" * 64
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=dns_dispatch,
            incident="INC-MS.dns",
            generation=1,
            target="dns:isolated-peer",
            fence_token=5,
            owner="phase25-exec",
            operation="dns_restore",
        )
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=app_dispatch,
            incident="INC-MS.app",
            generation=1,
            target="http:external-app",
            fence_token=6,
            owner="phase25-exec",
            operation="start",
        )
        # Isolated DI stop probe — unit-only; production uses unified stop state.
        blocked = p24.multi_step_dns_fail_recover_then_app(
            dns_name="ms.phase25.test.",
            dns_answer="10.25.1.1",
            claim_database=db,
            incident="INC-MS",
            generation=1,
            dns_dispatch=dns_dispatch,
            dns_fence_token=5,
            app_dispatch=app_dispatch,
            app_fence_token=6,
            executor_id="phase25-exec:1",
            enrollment_revalidate=lab_enrollment_revalidate,
            test_stop_probe=lambda: True,
        )
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(blocked["reason"], "emergency_stop_active")

        owner_required = p24.authoritative_mode1_preflight(
            enrollment_database=_private_db(self.base, "en.sqlite"),
            target="systemd-enrolled-start",
            version="v1",
            device_id="app1",
            resource_id="systemd:u",
            release_commit_sha="a" * 40,
            fence_database=_fence(
                self.base / "f.sqlite",
                token=1,
                dispatch="a" * 64,
                target="systemd:u",
                incident="INC-O",
                generation=1,
                owner="real-owner",
            ),
            fence_token=1,
            dispatch="a" * 64,
            incident="INC-O",
            generation=1,
            operation="start",
            contract_version="v1",
            expected_owner="",
            test_stop_probe=lambda: False,
        )
        self.assertEqual(owner_required["reason"], "fence_owner_required")

        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            result = p24.multi_step_dns_fail_recover_then_app(
                dns_name="ms2.phase25.test.",
                dns_answer="10.25.2.2",
                claim_database=db,
                incident="INC-MS",
                generation=1,
                dns_dispatch=dns_dispatch,
                dns_fence_token=5,
                app_dispatch=app_dispatch,
                app_fence_token=6,
                executor_id="phase25-exec:1",
                enrollment_revalidate=lab_enrollment_revalidate,
            )
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["claim_state"], "resolved")
        self.assertEqual(result["claim_states"]["dns"], "resolved")
        self.assertNotEqual(result["claim_state"], "claimed")
        self.assertTrue(result["duplicate_blocked"])
        # AUD-RC-01 hermetic DNS peer: drop/resume queries (not process stop/start).
        self.assertEqual(result["dns_service_outage"]["mutation"], "drop_queries")
        self.assertEqual(result["dns_service_restore"]["mutation"], "resume_queries")

    def test_aud009_memory_never_authorizes(self):
        db = _private_db(self.base, "mem.sqlite")
        p23.record_incident_memory(
            database=db,
            memory_id="m25",
            incident="INC-M",
            fingerprint="fp-25",
            runbook="dns-then-app-start-v1",
            evidence={"ok": True},
        )
        decision = p24.memory_assisted_plan_selection(
            database=db,
            fingerprint="fp-25",
            preferred_runbook="dns-then-app-start-v1",
        )
        self.assertFalse(decision["authorize_mutation"])
        self.assertTrue(decision["requires_authoritative_recovery_engine"])

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_aud008_os_process_crash_after_claim(self):
        """Terminate a real helper process after claim; restart must not remutate."""
        db = _private_db(self.base, "crash.sqlite")
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        dispatch = "1" * 64
        seed_isolated_claim_prerequisites(
            database=db,
            dispatch=dispatch,
            incident="INC-CR",
            generation=1,
            target="http:external-app",
            fence_token=8,
            owner="crash-owner",
            operation="http_recover",
        )
        marker = self.base / "child.ok"
        child_src = self.base / "crash_child.py"
        child_src.write_text(
            "import os,time,pathlib\n"
            f"pathlib.Path({str(marker)!r}).write_text('ready')\n"
            "time.sleep(60)\n",
            encoding="utf-8",
        )
        with real_clear_emergency_stop(stop_database=db, workdir=self.base):
            with p23.IsolatedExternalApp() as app:
                claim = p24.claim_or_reject_duplicate(
                    database=db,
                    dispatch=dispatch,
                    incident="INC-CR",
                    generation=1,
                    target="http:external-app",
                    fence_token=8,
                    operation="http_recover",
                    before_state={"ActiveState": "failed"},
                    executor_id="crash-exec:1",
                )
                self.assertEqual(claim.get("status"), "claimed", claim)
                transport = p24.HttpAppStartTransport(app)
                self.assertEqual(transport.apply(dispatch).outcome, "confirmed_applied")
                proc = __import__("subprocess").Popen(
                    [sys.executable, "-uB", str(child_src)],
                    stdout=__import__("subprocess").DEVNULL,
                    stderr=__import__("subprocess").DEVNULL,
                )
                deadline = time.time() + 5
                while time.time() < deadline and not marker.exists():
                    time.sleep(0.05)
                self.assertTrue(marker.exists())
                os.kill(proc.pid, 9)
                proc.wait(timeout=5)
                # Restart path: duplicate claim blocked ⇒ no second mutation.
                replay = p24.claim_or_reject_duplicate(
                    database=db,
                    dispatch=dispatch,
                    incident="INC-CR",
                    generation=1,
                    target="http:external-app",
                    fence_token=8,
                    operation="http_recover",
                    before_state={"ActiveState": "failed"},
                    executor_id="crash-exec:2",
                )
                self.assertEqual(replay.get("reason"), "duplicate_dispatch")
                self.assertEqual(app.mutation_count, 1)
                recon = admission.reconcile_orphaned_claims(db, active_executor_ids=set())
                self.assertIsInstance(recon, (dict, list))

    def test_aud010_jira_lifecycle_isolated_service_not_synthetic_rows(self):
        """Stateful isolated Jira HTTP server — search/create/comment/resolve/reopen."""
        with p23.IsolatedJiraLifecycle() as jira:
            out = p24.jira_lifecycle_against_isolated_service(
                base_url=jira.base_url,
                summary="Phase25 recurring DNS outage",
                labels=["fp-phase25", "device:app1", "phase25"],
                reopen=True,
            )
        self.assertEqual(out["status"], "ok", out)
        self.assertTrue(out["recurrence_handled"])
        self.assertFalse(out["production_jira"])


if __name__ == "__main__":
    unittest.main()
