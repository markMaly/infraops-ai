"""Phase 8 Security Center + Hybrid AI — hermetic fail-closed suites."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from resolver.application.use_cases.security_center import (
    SecurityCenterService,
    security_center_feature_honesty,
)
from resolver.domain.contracts.hybrid_ai_policy import (
    BANNED_BUDGET_TABLES,
    SINGLE_BUDGET_TABLE,
    HybridOptimizationGateInput,
    HybridPolicyDecision,
    assert_single_budget_table,
    evaluate_hybrid_policy,
    prompt_contains_secret_shape,
    redact_prompt_secrets,
)
from resolver.domain.contracts.security_center import (
    FORBIDDEN_SECURITY_ACTIONS,
    PrivilegeIsolationContract,
    assert_forbidden_action_denied,
    auth_regression_contracts,
    new_audit_event,
    phase_dependency_stubs,
    redact_security_fields,
)
from resolver.infrastructure.security.audit_trail import SqliteSecurityAuditTrail


class Phase8HybridPolicyGateTests(unittest.TestCase):
    def test_cloud_down_deterministic_fallback(self):
        decision = evaluate_hybrid_policy(
            HybridOptimizationGateInput(
                cloud_available=False,
                local_available=False,
                production_path=True,
            )
        )
        self.assertEqual(decision.verdict, "fallback")
        self.assertEqual(decision.path, "deterministic")
        self.assertEqual(decision.reason, "cloud_and_local_unavailable")
        self.assertEqual(decision.authority, "none")
        self.assertIs(decision.recommendations_authorize_mutation, False)
        self.assertIs(decision.dual_budget_fork, False)

    def test_stub_forbidden_on_production_path(self):
        decision = evaluate_hybrid_policy(
            HybridOptimizationGateInput(
                cloud_available=True,
                local_available=True,
                production_path=True,
                provider_is_stub=True,
            )
        )
        self.assertEqual(decision.verdict, "unavailable")
        self.assertEqual(decision.reason, "stub_recommend_forbidden_on_production_path")
        with self.assertRaises(ValueError):
            HybridPolicyDecision(
                verdict="allow",
                reason="bad",
                path="cloud",
                production_path=True,
                stub_allowed=True,
            )

    def test_stop_blocks_and_cannot_clear(self):
        decision = evaluate_hybrid_policy(
            HybridOptimizationGateInput(
                cloud_available=True,
                emergency_stop=True,
                requested_actions=("clear_emergency_stop",),
            )
        )
        self.assertEqual(decision.verdict, "deny")
        self.assertIn("clear_emergency_stop", decision.denied_actions)
        with self.assertRaises(ValueError):
            assert_forbidden_action_denied("grant_admission")

    def test_secret_prompt_redaction_and_deny(self):
        raw = "connect with api_key=sk-abcdefghijklmnopqrstuvwxyz password=hunter2"
        self.assertTrue(prompt_contains_secret_shape(raw))
        cleaned = redact_prompt_secrets(raw)
        self.assertNotIn("sk-abcdefghijklmnopqrstuvwxyz", cleaned)
        self.assertIn("<redacted>", cleaned)
        denied = evaluate_hybrid_policy(
            HybridOptimizationGateInput(
                cloud_available=True,
                prompt=raw,
                allow_secret_redaction=False,
            )
        )
        self.assertEqual(denied.verdict, "deny")
        self.assertEqual(denied.reason, "secret_shaped_prompt_denied")

    def test_single_budget_table_enforced(self):
        assert_single_budget_table(SINGLE_BUDGET_TABLE)
        for banned in BANNED_BUDGET_TABLES:
            with self.assertRaises(ValueError):
                assert_single_budget_table(banned)
        # Existing debt suite invariant: only hybrid_ai_engine owns DDL.
        offenders = []
        root = Path(__file__).resolve().parents[1] / "resolver"
        for path in root.rglob("*.py"):
            if path.name == "hybrid_ai_engine.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            if "CREATE TABLE" in text and "hybrid_ai_token_usage" in text:
                offenders.append(str(path))
        self.assertEqual(offenders, [])


class Phase8SecurityCenterTests(unittest.TestCase):
    def test_auth_contracts_honesty(self):
        rows = {c.surface: c for c in auth_regression_contracts(now=1_700_000_000.0)}
        self.assertEqual(rows["admin_csrf"].readiness, "ready")
        self.assertEqual(rows["live_cf_enroll"].readiness, "not_verified")
        self.assertEqual(rows["nuc_auth"].readiness, "not_verified")
        self.assertIs(rows["live_cf_enroll"].live_verified, False)
        self.assertEqual(rows["live_cf_enroll"].authority, "none")

    def test_privilege_isolation_fail_closed(self):
        ok = PrivilegeIsolationContract(agent_uid=10001, executor_privileged=True)
        self.assertTrue(ok.ok)
        bad = PrivilegeIsolationContract(agent_uid=0, executor_privileged=True)
        self.assertFalse(bad.ok)
        self.assertEqual(bad.reason, "agent_root_forbidden")
        with self.assertRaises(ValueError):
            PrivilegeIsolationContract(
                agent_uid=10001,
                authorizes_physical_execution=True,
            )

    def test_phase_dependency_stubs_blocked(self):
        stubs = {s.name: s for s in phase_dependency_stubs(now=1_700_000_000.0)}
        self.assertEqual(stubs["phase4_memory_secret_free_retrieve"].readiness, "blocked")
        self.assertEqual(stubs["phase3_twin_blast_radius_grounding"].readiness, "blocked")
        self.assertIs(stubs["phase4_memory_secret_free_retrieve"].invents_data, False)

    def test_audit_redacts_secrets(self):
        cleaned = redact_security_fields(
            {"path": "/login", "password": "secret", "api_key": "x", "remote": "1.1.1.1"}
        )
        self.assertNotIn("password", cleaned)
        self.assertNotIn("api_key", cleaned)
        self.assertEqual(cleaned["remote"], "1.1.1.1")
        event = new_audit_event(
            category="auth_failure",
            event="admin_login_failed",
            fields={"password": "nope", "remote": "10.0.0.1"},
            now=1_700_000_000.0,
        )
        self.assertNotIn("password", event.fields)
        self.assertEqual(event.authority, "none")
        self.assertIs(event.can_clear_emergency_stop, False)

    def test_sqlite_audit_trail_chain_and_no_budget_fork(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "sec-audit.sqlite"
            trail = SqliteSecurityAuditTrail(db)
            e1 = trail.append(
                new_audit_event(
                    category="auth_failure",
                    event="admin_login_failed",
                    fields={"remote": "9.9.9.9", "token": "leak"},
                    now=1.0,
                )
            )
            e2 = trail.append(
                new_audit_event(
                    category="hybrid_policy_denied",
                    event="hybrid_deny",
                    fields={"reason": "emergency_or_unified_stop"},
                    now=2.0,
                )
            )
            self.assertEqual(e1.prev_hash, "0" * 64)
            self.assertEqual(e2.prev_hash, e1.entry_hash)
            self.assertNotIn("token", e1.fields)
            honesty = trail.schema_honesty()
            self.assertIs(honesty["dual_budget_fork"], False)
            self.assertIs(honesty["owns_budget_ddl"], False)
            self.assertIs(honesty["competing_eda_bus"], False)
            self.assertEqual(honesty["budget_authority"], SINGLE_BUDGET_TABLE)
            self.assertIn("security_center_audit", honesty["tables"])
            self.assertNotIn(SINGLE_BUDGET_TABLE, honesty["tables"])

    def test_security_center_service_snapshot(self):
        svc = SecurityCenterService()
        snap = svc.snapshot(
            agent_uid=10001,
            hybrid_input=HybridOptimizationGateInput(
                cloud_available=False,
                local_available=True,
                production_path=True,
                prompt="api_key=sk-abcdefghijklmnopqrstuvwxyz",
            ),
            now=1_700_000_000.0,
        )
        self.assertEqual(snap.authority, "none")
        self.assertIs(snap.live_cf_enroll_verified, False)
        self.assertIs(snap.nuc_auth_verified, False)
        self.assertIs(snap.dual_budget_fork, False)
        self.assertIs(snap.physical_writes, False)
        self.assertEqual(snap.hybrid["path"], "local")
        self.assertEqual(snap.hybrid["memory_retrieve"]["status"], "blocked")
        self.assertEqual(snap.hybrid["twin_grounding"]["status"], "blocked")
        cats = {e.category for e in snap.recent_audit}
        self.assertIn("secret_redacted", cats)
        honesty = security_center_feature_honesty()
        self.assertEqual(honesty["overall"], "PARTIAL")
        self.assertEqual(honesty["live_cf_enroll"], "NOT IMPLEMENTED")
        self.assertEqual(honesty["production"], "NO-GO")

    def test_forbidden_actions_catalog_complete(self):
        required = {
            "clear_emergency_stop",
            "grant_admission",
            "mutate_mode",
            "fork_budget_ledger",
            "treat_stub_as_production",
        }
        self.assertTrue(required <= FORBIDDEN_SECURITY_ACTIONS)


if __name__ == "__main__":
    unittest.main()
