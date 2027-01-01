"""Evidence-based resolution ranking. Historical success never authorizes writes."""


def resolution_rank_candidates(candidates, *, current_evidence=None, policy=None):
    ranked = []
    evidence = current_evidence if isinstance(current_evidence, dict) else {}
    rules = policy if isinstance(policy, dict) else {}
    min_samples = int(rules.get("min_samples") or 2)
    fail_block = int(rules.get("fail_block") or 3)
    for raw in candidates or []:
        if not isinstance(raw, dict):
            continue
        successes = int(raw.get("historical_successes") or 0)
        failures = int(raw.get("historical_failures") or 0)
        comparable = int(raw.get("comparable_incidents") or (successes + failures))
        blocked = []
        contradictory = list(raw.get("contradictory_evidence") or [])
        if raw.get("conflicts_with_current_evidence") or (
            evidence.get("healthy_target") is True and raw.get("action") not in (None, "observe", "diagnose")
        ):
            contradictory.append("Current verified infrastructure evidence contradicts this historical action")
            blocked.append("current_evidence_precedence")
        if failures >= fail_block:
            blocked.append("repeated_failed_recovery")
        if comparable < min_samples and raw.get("requires_history"):
            blocked.append("insufficient_historical_samples")
        if raw.get("outdated") is True:
            blocked.append("outdated_recovery_strategy")
        if raw.get("context_compatible") is False:
            blocked.append("incompatible_context")
        classification = raw.get("confidence_classification")
        if classification not in ("SUPPORTED", "LIMITED", "UNKNOWN", "INSUFFICIENT_EVIDENCE"):
            if not raw.get("supporting_evidence"):
                classification = "INSUFFICIENT_EVIDENCE"
            elif comparable < min_samples:
                classification = "UNKNOWN"
            else:
                classification = "LIMITED" if failures else "SUPPORTED"
        score = 0
        score += 20 if raw.get("current_evidence") else 0
        score += min(15, successes * 3)
        score -= min(20, failures * 5)
        score -= 25 if blocked else 0
        score += 10 if raw.get("diagnoses_root_cause") else 0
        score -= 15 if raw.get("downstream_restart") and evidence.get("shared_upstream") else 0
        ranked.append({
            "action": raw.get("action"),
            "reasoning": raw.get("reasoning") or "Ranked from current evidence and recovery memory.",
            "supporting_evidence": list(raw.get("supporting_evidence") or []),
            "contradictory_evidence": contradictory,
            "confidence_classification": classification,
            "historical_successes": successes,
            "historical_failures": failures,
            "comparable_incidents": comparable,
            "expected_impact": raw.get("expected_impact") or "unknown",
            "estimated_duration_seconds": raw.get("estimated_duration_seconds"),
            "risk": raw.get("risk") or "unknown",
            "preconditions": list(raw.get("preconditions") or []),
            "rollback": raw.get("rollback") or "unknown",
            "verification_plan": raw.get("verification_plan") or "independent_health_and_stability_checkpoints",
            "rejection_reasons": blocked,
            "blocked": bool(blocked),
            "execution_authorized": False,
            "historical_success_authorizes_execution": False,
            "score": score,
        })
    ranked.sort(key=lambda row: (row["blocked"], -row["score"], str(row.get("action") or "")))
    return ranked
