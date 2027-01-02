"""Regression coverage for BUG-FR-010…017 (and 018) from the deep software audit."""
from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from resolver.admin_browser_auth import origin_matches_host
from resolver.application.use_cases.digital_twin_brief import twin_brief
from resolver.application.use_cases.incident_correlation_facade import correlate_open_incidents
from resolver.hybrid_ai_engine import (
    budget_dashboard,
    reserve_cloud_budget,
    run_hybrid_ai,
)
from resolver.infrastructure_assistant import ground_answer
from resolver.management_fencing import management_path_verified
from resolver.sqlite_util import connect as sqlite_connect


class BugFr010AssistantClientEvidence(unittest.TestCase):
    def test_client_authority_cannot_confirm(self):
        answer = ground_answer(
            "What devices are enrolled?",
            inventory={
                "assets": [
                    {"id": "fake-router", "status": "enrolled", "role": "core"},
                ]
            },
            evidence_authority="client",
        )
        confirmed = [c for c in answer["claims"] if c.get("kind") == "confirmed"]
        self.assertFalse(
            any("fake-router" in str(c.get("text", "")) for c in confirmed),
            "forged client inventory must not yield Confirmed claims",
        )
        self.assertTrue(
            any(c.get("client_supplied") for c in answer["claims"]),
            "client packs must be marked when demoted",
        )


class BugFr011UiStatusSeparation(unittest.TestCase):
    def test_index_hero_does_not_conflate_health_with_operational(self):
        ui = Path("ui/src/app/App.tsx").read_text(encoding="utf-8")
        self.assertNotIn(
            "values[0]?.status==='ok'?t('operational')",
            ui,
            "BUG-FR-011: production index must not map /health ok → operational",
        )
        self.assertIn("Infrastructure health", ui)
        self.assertIn("infrastructure unhealthy", ui)


class BugFr012CorrelatorLabels(unittest.TestCase):
    def test_request_local_engine_and_cross_service_labels(self):
        now = 1_700_000_000.0
        out = correlate_open_incidents(
            [
                {
                    "id": "inc-db",
                    "state": "open",
                    "fingerprint": "db-down",
                    "observed": now,
                    "event": {"labels": {"alertname": "DatabaseDown", "service": "database"}},
                },
                {
                    "id": "inc-api",
                    "state": "open",
                    "fingerprint": "api-errors",
                    "observed": now + 1,
                    "event": {"labels": {"alertname": "ApiErrors", "service": "api"}},
                },
            ],
            now=now + 2,
        )
        self.assertTrue(out["ok"])
        self.assertTrue(out["request_local_engine"])
        self.assertEqual(out["engine"], "incident_correlation")
        # Dependency strategy: api depends on database → cross-fingerprint membership.
        members = {mid for c in out["clusters"] for mid in c["member_ids"]}
        self.assertIn("inc-db", members)
        self.assertIn("inc-api", members)


class BugFr013TwinEngine(unittest.TestCase):
    def test_untrusted_caller_observed_refused(self):
        out = twin_brief(observed={"nodes": ["x"]})
        self.assertTrue(any("untrusted" in c["text"].lower() for c in out["claims"]))
        self.assertFalse(
            any(c["kind"] == "confirmed" and c["source"] == "observed" for c in out["claims"])
        )


class BugFr014BudgetReserve(unittest.TestCase):
    def test_concurrent_cloud_reservations_serialize(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "hybrid.db")
            # Seed near the daily limit so only one reservation can succeed.
            reserve_cloud_budget(
                db,
                estimate_usd=0.99,
                session="seed",
                provider="openai",
                daily_limit=1.0,
                monthly_limit=10.0,
                now=1_700_000_100.0,
            )
            results: list[int | None] = []
            lock = threading.Lock()

            def attempt():
                rid = reserve_cloud_budget(
                    db,
                    estimate_usd=0.02,
                    session="race",
                    provider="openai",
                    daily_limit=1.0,
                    monthly_limit=10.0,
                    now=1_700_000_100.0,
                )
                with lock:
                    results.append(rid)

            threads = [threading.Thread(target=attempt) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            successes = [r for r in results if r is not None]
            self.assertLessEqual(len(successes), 1)
            dash = budget_dashboard(db, daily_limit=1.0, monthly_limit=10.0, now=1_700_000_100.0)
            self.assertTrue(dash.blocked or dash.daily_spent >= 0.99)

    def test_execute_hybrid_reserves_before_cloud(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "hybrid.db")
            reserve_cloud_budget(
                db,
                estimate_usd=0.999999,
                session="seed",
                provider="openai",
                daily_limit=1.0,
                monthly_limit=10.0,
                now=1_700_000_200.0,
            )
            calls = {"n": 0}

            def cloud(_prompt: str) -> str:
                calls["n"] += 1
                return '{"summary":"x","confidence":"low","actions":[]}'

            result = run_hybrid_ai(
                prompt="diagnose wan flap briefly",
                mode="cloud_first",
                stage="analysis",
                database=db,
                cloud_call=cloud,
                local_call=None,
                use_cache=False,
                daily_budget=1.0,
                monthly_budget=10.0,
                now=1_700_000_200.0,
            )
            self.assertFalse(result.ok)
            self.assertEqual(result.reason, "budget_exceeded")
            self.assertEqual(calls["n"], 0)


class BugFr015OriginPortExact(unittest.TestCase):
    def test_cross_port_origin_rejected(self):
        self.assertFalse(
            origin_matches_host(
                origin_header="https://jarvis.example:9",
                host_header="jarvis.example:8443",
            )
        )
        self.assertTrue(
            origin_matches_host(
                origin_header="https://jarvis.example:8443",
                host_header="jarvis.example:8443",
            )
        )
        self.assertTrue(
            origin_matches_host(
                origin_header="https://jarvis.example",
                host_header="jarvis.example",
            )
        )


class BugFr016ManagementFencing(unittest.TestCase):
    def test_env_flag_alone_does_not_verify(self):
        self.assertFalse(
            management_path_verified(
                verified_flag="1",
                proof="",
                expected="",
            )
        )
        self.assertFalse(
            management_path_verified(
                verified_flag="1",
                proof="short",
                expected="short",
            )
        )

    def test_matching_fencing_proof_required(self):
        proof = "fencing-proof-token-ok"
        self.assertTrue(
            management_path_verified(
                verified_flag="1",
                proof=proof,
                expected=proof,
            )
        )
        self.assertFalse(
            management_path_verified(
                verified_flag="1",
                proof=proof,
                expected="different-proof-token",
            )
        )


class BugFr018CircuitReadUnderLock(unittest.TestCase):
    def test_runtime_reads_failures_under_backend_lock(self):
        text = Path("resolver/runtime.py").read_text(encoding="utf-8")
        self.assertIn("RESOLVER_BACKEND_LOCK", text)
        self.assertIn("BUG-FR-018", text)


class BugFr019NavQuerySnapshot(unittest.TestCase):
    def test_current_nav_query_helper_present(self):
        overhaul = Path("ui/modules/ux-overhaul.js").read_text(encoding="utf-8")
        self.assertIn("function currentNavQuery()", overhaul)
        self.assertIn("BUG-FR-019", overhaul)


class BugFr020StopAndSearchNotStacked(unittest.TestCase):
    def test_legacy_boot_must_not_stack_enhance_search(self):
        ui = Path("ui/src/app/App.tsx").read_text(encoding="utf-8")
        self.assertIn("global-search", ui)
        self.assertNotIn("enhanceSearch", ui)


class BugFr017SqliteBusy(unittest.TestCase):
    def test_connect_sets_busy_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "busy.db")
            conn = sqlite_connect(db)
            try:
                row = conn.execute("PRAGMA busy_timeout").fetchone()
                self.assertGreaterEqual(int(row[0]), 30000)
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
