"""F105–F140 foundations: diagnostics, simulation, memory, independence, automation, reliability."""
import unittest

from resolver.advanced_diagnostics import (
    compile_runbook,
    investigate_dns_chain,
    reconstruct_packet_path,
    replay_diagnostic_evidence,
    resolve_evidence_conflicts,
    select_diagnostic_depth,
)
from resolver.infrastructure_simulation import (
    generate_incident_scenario,
    sandbox_model,
    simulate_change_impact,
    simulate_dns_monitoring_failure,
    simulate_network_failure,
    tournament_rank_strategies,
)
from resolver.offline_independence import (
    build_recovery_package,
    control_plane_watchdog,
    management_access_recovery,
    offline_emergency_mode,
)
from resolver.operational_memory_advanced import (
    consolidate_knowledge,
    invalidate_stale_knowledge,
    record_decision,
    record_failed_strategy,
    record_successful_strategy,
    temporal_query,
)
from resolver.personal_automation import (
    apply_infrastructure_profile,
    classify_notification,
    emergency_dns_readiness,
    evaluate_automation_rule,
    power_recovery_sequence,
    prepare_maintenance,
    shortcuts_safe_actions,
    validate_automation_draft,
)
from resolver.platform_reliability import (
    database_lifecycle,
    deployment_postflight,
    deployment_preflight,
    durable_job_scheduler,
    platform_self_diagnostics,
    production_readiness_registry,
    verify_event_ledger,
)


class PhaseMIndependenceTests(unittest.TestCase):
    def test_offline_disables_cloud_paths(self):
        result = offline_emergency_mode(
            {"openai": False, "local_ai": False, "jira": False, "cloudflare": False, "internet": False},
            enrolled_runbooks=["technitium_dns_unavailable"],
        )
        self.assertEqual(result["mode"], "offline_emergency")
        self.assertIn("cloud_model_calls", result["disabled_operations"])
        self.assertFalse(result["automatic_write"])

    def test_watchdog_rejects_mutual_restart(self):
        with self.assertRaises(ValueError):
            control_plane_watchdog(
                {"watchdog_host": "pi_watchdog", "targets": ["nuc"], "allowed_recoveries": ["mutual_restart_loop"]},
                {},
            )

    def test_management_path_never_weakens_auth(self):
        result = management_access_recovery(
            [{"path_id": "ccr_local", "target": "ccr2004", "method": "https_lan", "depends_on": ["lan"], "verified": True}],
            ["dns1"],
        )
        self.assertTrue(result["paths"][0]["usable"])
        self.assertFalse(result["paths"][0]["weaken_firewall"])

    def test_recovery_package_blocks_credentials(self):
        with self.assertRaises(ValueError):
            build_recovery_package({}, include_credentials=True)
        pkg = build_recovery_package({
            "version": "1.0.0",
            "inventory_ref": "inv-1",
            "topology_ref": "topo-1",
            "documentation_ref": "doc-1",
            "config_backup_refs": ["cfg-a"],
            "agent_manifest_ref": "agent-1",
            "database_backup_refs": ["db-a"],
            "emergency_runbooks": ["offline_dns"],
            "restoration_order": ["network", "dns", "nuc"],
        })
        self.assertFalse(pkg["contains_plaintext_credentials"])
        self.assertEqual(len(pkg["integrity_sha256"]), 64)


class PhaseMReliabilityTests(unittest.TestCase):
    def test_ledger_detects_duplicates(self):
        result = verify_event_ledger([
            {"id": "e1", "ts": 1.0, "incident": "i1", "generation": 1},
            {"id": "e1", "ts": 2.0, "incident": "i1", "generation": 2},
        ])
        self.assertTrue(any(i["kind"] == "duplicate_id" for i in result["issues"]))
        self.assertFalse(result["tamper_proof_claimed"])

    def test_scheduler_protects_nuc_and_nonreplay_writes(self):
        with self.assertRaises(ValueError):
            durable_job_scheduler([{
                "job_id": "w1", "kind": "recovery_reconcile", "priority": "high",
                "owner": "agent", "replayable": True, "physical_write": True,
            }])
        result = durable_job_scheduler(
            [{"job_id": "d1", "kind": "diagnostic", "priority": "low", "owner": "agent", "replayable": True},
             {"job_id": "d2", "kind": "inventory", "priority": "critical", "owner": "agent", "replayable": True}],
            concurrency_limit=1,
            nuc_load={"cpu_percent": 95},
        )
        self.assertEqual(result["runnable"][0]["job_id"], "d2")
        self.assertTrue(result["nuc_protected"])

    def test_database_never_deletes_unresolved_claims(self):
        result = database_lifecycle({"integrity_ok": True, "bytes": 100, "disk_free_bytes": 10**10, "backup_verified": True}, unresolved_physical_claims=2)
        self.assertFalse(result["retention_deletes_unresolved_claims"])
        self.assertFalse(result["retention_allowed"])

    def test_deploy_gates_and_readiness_invalidation(self):
        pre = deployment_preflight({k: True for k in (
            "commit_signature_ok", "artifact_integrity_ok", "config_compatible", "migration_compatible",
            "disk_space_ok", "dependencies_ok", "no_ambiguous_physical_ops", "backup_available",
        )})
        self.assertTrue(pre["allowed"])
        self.assertFalse(pre["auto_rollback_across_incompatible_migrations"])
        post = deployment_postflight({k: True for k in ("agent_ok", "executor_ok", "worker_ok", "database_ok", "api_compatible", "ui_ok")})
        self.assertTrue(post["healthy"])
        diag = platform_self_diagnostics({"stalled_workers": ["incident"], "write_components_degraded": True})
        self.assertTrue(diag["safe_read_only_when_writes_degraded"])
        ready = production_readiness_registry(
            [{"feature_id": "f123", "implementation_version": "1", "last_validation": 1.0, "physical_acceptance": True}],
            {"f123": "2"},
        )
        self.assertTrue(ready["features"][0]["invalidated"])
        self.assertFalse(ready["features"][0]["authorizes_changed_operations"])


class PhaseNDiagnosticsTests(unittest.TestCase):
    def test_runbook_requires_promotion(self):
        draft = compile_runbook({
            "runbook_id": "dns_down",
            "symptoms": ["technitium_unavailable"],
            "resources": ["dns1"],
            "required_observations": ["dns_udp"],
            "preconditions": ["enrolled"],
            "decision_branches": [{"when": "dns1_down", "then": "check_dns2"}],
            "expected_results": ["dns_restored"],
            "failure_handling": ["escalate"],
            "escalation_conditions": ["both_down"],
            "status": "draft",
        })
        self.assertFalse(draft["autonomous_use"])
        promoted = compile_runbook({**draft, "status": "promoted", "decision_branches": draft["decision_branches"]})
        # compile_runbook needs full required fields again
        promoted = compile_runbook({
            "runbook_id": "dns_down",
            "symptoms": ["technitium_unavailable"],
            "resources": ["dns1"],
            "required_observations": ["dns_udp"],
            "preconditions": ["enrolled"],
            "decision_branches": [{"when": "dns1_down", "then": "check_dns2"}],
            "expected_results": ["dns_restored"],
            "failure_handling": ["escalate"],
            "escalation_conditions": ["both_down"],
            "status": "promoted",
        })
        self.assertTrue(promoted["autonomous_use"])

    def test_depth_avoids_healthy_requery(self):
        result = select_diagnostic_depth({"severity": "high", "uncertainty": 0.9, "healthy_device_requery": True})
        self.assertEqual(result["depth"], "quick_health_check")

    def test_packet_path_marks_inferred(self):
        result = reconstruct_packet_path(
            {"client_ip": "192.168.1.10", "expected_dns": "dns1", "expected_wan": "starlink"},
            {"client": {"reachable": True}, "wan": {"reachable": False}},
        )
        self.assertFalse(result["unrestricted_packet_capture"])
        self.assertIn(result["first_failing_segment"], ("wan", "dns", "external", "switch", "core_router", "wireless_or_access", None))

    def test_dns_chain_privacy_and_origin(self):
        result = investigate_dns_chain({
            "dns1_availability": {"status": "failed"},
            "dns2_availability": {"status": "failed"},
            "public_authoritative": {"status": "ok"},
        })
        self.assertEqual(result["failure_origin"], "local_dns_redundancy_lost")
        self.assertFalse(result["retains_household_browsing_history"])

    def test_conflicts_not_optimistically_replaced(self):
        result = resolve_evidence_conflicts([
            {"claim": "docker_running", "value": True, "source": "docker", "direct_device": True, "observed": 1000.0, "independent": True},
            {"claim": "docker_running", "value": False, "source": "health", "independently_verified": True, "observed": 1001.0, "independent": True},
        ], now=1002.0)
        self.assertFalse(result["optimistic_replacement"])
        self.assertTrue(result["preserved_all_evidence"])

    def test_replay_never_reexecutes(self):
        result = replay_diagnostic_evidence({
            "incident_id": "inc1",
            "topology": {},
            "service_status": {},
            "metrics": {},
            "alerts": {},
            "device_observations": [],
            "model_recommendations": [],
            "policies": {},
            "operator_decisions": [],
            "diagnostic_path": "dns_first",
        })
        self.assertTrue(result["observational_only"])
        self.assertFalse(result["reexecutes_physical_operations"])


class PhaseOMemoryTests(unittest.TestCase):
    def test_temporal_and_strategy_memory(self):
        temporal = temporal_query([
            {"device": "dns1", "attribute": "port", "value": "ether3", "observed": 100.0},
            {"device": "dns1", "attribute": "port", "value": "ether5", "observed": 200.0},
        ], "port_connection", at_time=150.0)
        self.assertEqual(temporal["historical"][0]["value"], "ether3")
        success = record_successful_strategy({
            "strategy_id": "s1", "context": "dns", "device_identities": ["dns1"],
            "symptoms": ["down"], "preconditions": ["enrolled"], "operations": ["restart"],
            "verification_evidence": {"ok": True}, "duration_seconds": 30,
        })
        self.assertFalse(success["authorizes_physical_execution"])
        fail = record_failed_strategy({"strategy_id": "s1", "failure_kind": "failed_verification"})
        self.assertTrue(fail["prevent_repeat_under_equivalent_conditions"])

    def test_consolidation_freshness_decisions(self):
        cons = consolidate_knowledge([
            {"key": "dns_failover", "evidence_ref": "e1", "confidence": 0.8},
            {"key": "dns_failover", "evidence_ref": "e2", "conflict": "timing"},
        ])
        self.assertTrue(cons["entries"][0]["requires_review"])
        self.assertFalse(cons["entries"][0]["promotable_to_runbook"])
        fresh = invalidate_stale_knowledge(
            [{"knowledge_id": "k1", "depends_on_kinds": ["dns_config_changed"]}],
            [{"kind": "dns_config_changed"}],
        )
        self.assertTrue(fresh["entries"][0]["excluded_from_current_decisions"])
        with self.assertRaises(ValueError):
            record_decision({"decision_id": "d1", "topic": "wan", "choice": "starlink", "recorded_reason": "x"}, invent_reason=True)
        dec = record_decision({"decision_id": "d1", "topic": "wan", "choice": "starlink", "recorded_reason": "Lower latency observed"})
        self.assertFalse(dec["invented"])


class PhasePSimulationTests(unittest.TestCase):
    def test_sandbox_and_failures(self):
        sb = sandbox_model(["ccr2004", "dns1", "starlink"], {"dns1": "failed"})
        self.assertTrue(sb["isolated_environment"])
        self.assertFalse(sb["physical_acceptance_evidence"])
        net = simulate_network_failure("both_wan_unavailable", {"internet": ["starlink", "teltonika"], "lan_mgmt": ["ccr2004"]})
        self.assertIn("internet", net["impacted_services"])
        dns = simulate_dns_monitoring_failure("both_dns_unavailable", {"dns1": ["dns2"], "dns2": ["dns1"]})
        self.assertTrue(dns["circular_dependencies"])

    def test_tournament_and_change_and_historical(self):
        rank = tournament_rank_strategies([
            {"strategy_id": "a", "success": True, "operations": 5, "time_to_recovery": 100, "availability_impact": 2, "risk": 1, "permissions": ["read"], "ai_cost": 1, "unnecessary_modifications": 0},
            {"strategy_id": "b", "success": True, "operations": 1, "time_to_recovery": 10, "availability_impact": 0, "risk": 0, "permissions": [], "ai_cost": 0, "unnecessary_modifications": 0},
        ])
        self.assertEqual(rank["winner"], "b")
        self.assertTrue(rank["ranking"][0]["still_requires_real_policy_and_acceptance"])
        impact = simulate_change_impact("dns1", "service", {"plex": ["dns1"]}, ["dns1"], ["ccr2004"])
        self.assertTrue(impact.get("domain_effects", {}).get("dns") or impact.get("blocked") is False)
        with self.assertRaises(ValueError):
            generate_incident_scenario({}, include_private=True)
        scen = generate_incident_scenario({
            "incident_id": "i1",
            "initial_state": {"dns1": "up", "password": "secret"},
            "fault_sequence": ["dns1_down"],
            "expected_observations": ["dns_udp_fail"],
        })
        self.assertNotIn("password", scen["initial_state"])


class PhaseQAutomationTests(unittest.TestCase):
    def test_emergency_dns_and_power(self):
        with self.assertRaises(ValueError):
            emergency_dns_readiness({"silent_external_redirect": True})
        dns = emergency_dns_readiness({
            "independent_checks": True, "offline_manifests": True, "management_paths": True,
            "emergency_resolver_enrolled": True, "fallback_policy_accepted": True,
        })
        self.assertTrue(dns["ready"])
        power = power_recovery_sequence({"mikrotik_network": True, "dns_raspberry_pis": False}, power_capacity_limited=True)
        self.assertFalse(power["assumes_controllable_power_hardware"])
        self.assertFalse(power["simultaneous_high_load_startup"])

    def test_automation_profiles_notifications_shortcuts(self):
        rule = evaluate_automation_rule(
            {"rule_id": "r1", "trigger": "wan_failover", "conditions": {"to": "teltonika"}, "actions": ["send_notification"], "cooldown_seconds": 60},
            {"type": "wan_failover", "to": "teltonika"},
            now=1000.0,
            last_fired=990.0,
        )
        self.assertEqual(rule["suppressed"], "cooldown")
        self.assertFalse(rule["execution_authorization"])
        draft = validate_automation_draft({
            "trigger": "dns_redundancy_lost", "conditions": {}, "actions": ["create_incident"], "verification": "notify_only",
        })
        self.assertTrue(draft["valid"])
        with self.assertRaises(ValueError):
            apply_infrastructure_profile("gaming", {"bypass_emergency_stop": True})
        profile = apply_infrastructure_profile("vacation", {"notification_priorities": {"info": "low"}}, emergency_stop=True)
        self.assertEqual(profile["profile"], "emergency")
        note = classify_notification({"safety_critical": True}, quiet_hours=True, escalation_rules={"critical": True})
        self.assertEqual(note["class"], "immediate_action")
        self.assertTrue(note["deliver"])
        maint = prepare_maintenance({"service_availability_ok": True, "active_plex_sessions": 2})
        self.assertTrue(maint["recommend_postponement"])
        self.assertFalse(maint["automatic_start_from_calendar"])
        with self.assertRaises(ValueError):
            shortcuts_safe_actions("show_infrastructure_status", authenticated=True, expose_admin_token=True)
        sc = shortcuts_safe_actions("jarvis_briefing", authenticated=True)
        self.assertTrue(sc["allowed"])
        self.assertFalse(sc["physical_write"])


if __name__ == "__main__":
    unittest.main()
