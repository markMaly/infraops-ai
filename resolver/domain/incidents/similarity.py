"""Deterministic, explainable historical incident matching."""
import re

_INCIDENT_SIMILARITY_TOKEN = re.compile(r"[a-z0-9]{2,}")


def incident_similarity_tokens(value):
    if not isinstance(value, str):
        return set()
    return set(_INCIDENT_SIMILARITY_TOKEN.findall(value.lower()))


def incident_similarity_score(current, candidate):
    """Return an explainable score. Numeric confidence is never invented."""
    if not isinstance(current, dict) or not isinstance(candidate, dict):
        return {
            "matched": False,
            "score": 0,
            "reasons": [],
            "differences": ["invalid_record"],
            "classification": "INSUFFICIENT_EVIDENCE",
        }
    reasons = []
    differences = []
    score = 0
    pairs = (
        ("fingerprint", 40, "Exact fingerprint"),
        ("service", 18, "Same service"),
        ("component", 12, "Same infrastructure component"),
        ("environment", 8, "Same environment"),
        ("site", 8, "Same site"),
        ("category", 8, "Same failure category"),
        ("error_signature", 16, "Matching error signature"),
        ("root_cause", 12, "Same recorded root cause"),
        ("config_version", 4, "Same configuration version"),
        ("previous_resolution", 6, "Same previous resolution"),
    )
    compared = 0
    for field, weight, label in pairs:
        left = current.get(field)
        right = candidate.get(field)
        if left in (None, "") or right in (None, ""):
            continue
        compared += 1
        if str(left).lower() == str(right).lower():
            score += weight
            reasons.append(label)
        else:
            differences.append(field + " differs")
    left_symptoms = incident_similarity_tokens(current.get("symptoms") or current.get("summary") or "")
    right_symptoms = incident_similarity_tokens(candidate.get("symptoms") or candidate.get("summary") or "")
    if left_symptoms and right_symptoms:
        compared += 1
        overlap = left_symptoms & right_symptoms
        if overlap:
            score += min(12, 3 * len(overlap))
            reasons.append("Overlapping symptoms: " + ", ".join(sorted(overlap)[:6]))
        else:
            differences.append("symptoms differ")
    left_deps = set(current.get("dependencies") or [])
    right_deps = set(candidate.get("dependencies") or [])
    if left_deps and right_deps:
        compared += 1
        shared = left_deps & right_deps
        if shared:
            score += min(10, 2 * len(shared))
            reasons.append("Shared dependency chain")
        else:
            differences.append("dependency chain differs")
    if compared == 0:
        classification = "INSUFFICIENT_EVIDENCE"
    elif score >= 40:
        classification = "STRONG_MATCH"
    elif score >= 18:
        classification = "PARTIAL_MATCH"
    elif reasons:
        classification = "WEAK_MATCH"
    else:
        classification = "NO_MATCH"
    return {
        "matched": classification in ("STRONG_MATCH", "PARTIAL_MATCH"),
        "score": score,
        "reasons": reasons,
        "differences": differences,
        "classification": classification,
        "compared_signals": compared,
        "semantic_matching": False,
    }
