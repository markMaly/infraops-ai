"""Recovery decision rules. Historical evidence is never write authority."""
from resolver.domain.contracts.observation_clock import finite_measurement, observation_time

DECISIONS = (
    "REUSE_VERIFIED_RUNBOOK",
    "DIAGNOSE_FIRST",
    "INVESTIGATE_UPSTREAM",
    "WAIT_FOR_EVIDENCE",
    "ALTERNATIVE_REMEDIATION",
    "SUPPRESS_REPEATED_REPAIR",
    "ESCALATE_TO_OPERATOR",
    "OBSERVE_RECOVERY",
)

MODES = ("DISABLED", "SHADOW", "ENFORCED")

def _stable_first_attempts(exact):
    seen = set()
    count = 0
    for record in exact:
        key = (record["incident"], record["generation"])
        if key in seen:
            continue
        seen.add(key)
        if record.get("corrupt"):
            continue
        if record["outcome_state"] == "VERIFIED_SUCCESS" and record.get("verification_result") == "independent" and record.get("stability_seconds") not in (None, 0):
            count += 1
    return count

def adaptive_recovery_decide(context, now=None):
    stamp = observation_time(now)
    context = context if isinstance(context, dict) else {}
    mode = context.get("mode") or "DISABLED"
    decision = {
        "decision": "DIAGNOSE_FIRST",
        "reason": "default_diagnosis",
        "supporting_evidence": [],
        "confidence": "unknown",
        "uncertainty": "high",
        "previous_incidents": context.get("previous_incidents") or [],
        "rejected_alternatives": [],
        "required_prerequisites": ["emergency_stop_clear", "enrollment", "independent_verification"],
        "next_verification": "collect_live_evidence",
        "policy_verdict": "deny_write",
        "authority": "none",
        "mode": mode,
        "applies_to_dispatch": mode == "ENFORCED",
        "decided_at": stamp,
    }
    if context.get("emergency_stop") is not False or context.get("policy_denied") or context.get("stale_generation") or context.get("pending_dispatch") or context.get("quarantine"):
        decision.update(decision="ESCALATE_TO_OPERATOR", reason="existing_restriction", policy_verdict="preserve_restriction", next_verification="operator_review")
        return decision
    memory_status = context.get("memory_status")
    if memory_status == "MEMORY_UNAVAILABLE" or context.get("missing_identity") or context.get("contradictory_evidence"):
        decision.update(decision="WAIT_FOR_EVIDENCE", reason="memory_or_identity_unavailable", uncertainty="high", next_verification="read_only_diagnostics")
        return decision
    if context.get("operator_feedback") in ("incorrect_recommendation", "repair_unsuccessful", "incorrect_diagnosis", "additional_review_required"):
        decision.update(decision="DIAGNOSE_FIRST" if context.get("operator_feedback") != "additional_review_required" else "ESCALATE_TO_OPERATOR", reason="operator_feedback", next_verification="operator_review")
        return decision
    if context.get("failed_attempt_blocked") or (context.get("cooldown") or {}).get("active"):
        decision.update(
            decision="SUPPRESS_REPEATED_REPAIR",
            reason="same_action_failed_or_relapsed",
            next_verification="investigate_upstream",
            rejected_alternatives=[{"action": context.get("action_id"), "reason": context.get("failed_reason") or "relapse_or_failed_attempt"}],
        )
        if context.get("upstream_unhealthy"):
            decision.update(decision="INVESTIGATE_UPSTREAM", reason="upstream_dependency_unhealthy")
        elif context.get("alternative_action"):
            decision.update(decision="ALTERNATIVE_REMEDIATION", reason="enrolled_alternative_available")
        elif context.get("diagnostics_exhausted"):
            decision.update(decision="ESCALATE_TO_OPERATOR", reason="no_safe_alternative")
        return decision
    if context.get("upstream_unhealthy"):
        decision.update(decision="INVESTIGATE_UPSTREAM", reason="affected_service_may_be_downstream", next_verification="host_or_dependency_check")
        return decision
    if context.get("dependency_unknown"):
        decision.update(decision="WAIT_FOR_EVIDENCE", reason="required_dependency_health_unknown", next_verification="collect_dependency_health")
        return decision
    if context.get("observation_pending"):
        decision.update(decision="OBSERVE_RECOVERY", reason="post_repair_stability_incomplete", next_verification="stability_checkpoint", policy_verdict="no_new_write")
        return decision
    stable = int(context.get("stable_verified_count") or 0)
    if stable >= 2 and context.get("existing_fast_path_ok") is True and context.get("evidence_fresh") is True:
        decision.update(
            decision="REUSE_VERIFIED_RUNBOOK",
            reason="two_stable_independent_first_attempts",
            confidence="moderate",
            uncertainty="low",
            policy_verdict="live_prerequisites_still_required",
            next_verification="revalidate_before_dispatch",
        )
        return decision
    if context.get("missing_evidence"):
        decision.update(decision="WAIT_FOR_EVIDENCE", reason="incomplete_or_stale_evidence")
        return decision
    decision["policy_verdict"] = "existing_approval_policy"
    return decision

def adaptive_slovak_explanation(decision, evidence=None):
    evidence = evidence if isinstance(evidence, dict) else {}
    kind = (decision or {}).get("decision")
    if kind == "SUPPRESS_REPEATED_REPAIR":
        minutes = evidence.get("stability_minutes")
        if type(minutes) in (int, float):
            return "Posledný reštart služby pomohol iba na %s minút. Rovnakú opravu som dočasne pozastavila a preverujem dostupnosť nadradeného servera." % int(minutes)
        return "Rovnakú opravu som dočasne pozastavila, pretože predchádzajúci pokus nebol stabilný. Ďalší krok je overiť nadradenú závislosť."
    if kind == "INVESTIGATE_UPSTREAM":
        return "Postihnutá služba môže byť dôsledkom výpadku nadradeného systému. Najprv preverím dostupnosť hostiteľa a závislostí."
    if kind == "REUSE_VERIFIED_RUNBOOK":
        return "Dve nezávisle overené a stabilné obnovy pre rovnaký cieľ dovoľujú existujúcu skratku. Živé predpoklady sa aj tak znova overia pred zápisom."
    if kind == "WAIT_FOR_EVIDENCE":
        return "Historická pamäť alebo dôkazy nie sú dostupné. Bez nich nepovažujem opravu za povolenú."
    if kind == "ESCALATE_TO_OPERATOR":
        return "Bezpečný automatický plán nie je k dispozícii. Incident odovzdávam operátorovi spolu s dôkazmi."
    if kind == "OBSERVE_RECOVERY":
        return "Príkaz sa vykonal, ale trvalá obnova ešte nie je potvrdená. Pokračujem v nezávislom pozorovaní."
    if kind == "ALTERNATIVE_REMEDIATION":
        return "Pôvodná oprava je pozastavená. Vyhodnocujem inú zapísanú nápravu a jej simuláciu, bez automatického oprávnenia."
    return "Najprv diagnostikujem aktuálny stav. Historický úspech sám osebe nepovoľuje zásah."

def adaptive_evidence_freshness(case, sample, now=None, graph_revision=None, expected_graph_revision=None, enrollment_revision=None, expected_enrollment_revision=None, settings=None):
    stamp = observation_time(now)
    cfg = settings if isinstance(settings, dict) else {"clock_skew": 5, "freshness": 120}
    if sample is None:
        return {"state": "UNKNOWN", "fresh": False, "reason": "evidence_missing"}
    if not isinstance(sample, dict):
        return {"state": "UNKNOWN", "fresh": False, "reason": "evidence_unreadable"}
    sample_time = sample.get("sample_time", sample.get("observed"))
    if sample_time is None or not finite_measurement(sample_time):
        return {"state": "UNKNOWN", "fresh": False, "reason": "timestamp_missing"}
    if float(sample_time) > stamp + cfg["clock_skew"]:
        return {"state": "CONFLICTING", "fresh": False, "reason": "future_timestamp"}
    if expected_enrollment_revision and enrollment_revision and expected_enrollment_revision != enrollment_revision:
        return {"state": "CONFLICTING", "fresh": False, "reason": "enrollment_revision_changed"}
    if expected_graph_revision and graph_revision and expected_graph_revision != graph_revision:
        return {"state": "CONFLICTING", "fresh": False, "reason": "graph_revision_changed"}
    if isinstance(case, dict) and case.get("generation") is not None and sample.get("generation") is not None and int(sample["generation"]) != int(case["generation"]):
        return {"state": "CONFLICTING", "fresh": False, "reason": "incident_generation_mismatch"}
    age = stamp - float(sample_time)
    if age > cfg["freshness"]:
        return {"state": "STALE", "fresh": False, "reason": "sample_stale", "age": age}
    return {"state": "FRESH", "fresh": True, "reason": None, "age": age}
