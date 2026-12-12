"""Deterministic routing policy, not a model's self-assessed confidence."""

AI_MODES = (
    "local_first",
    "local_only",
    "cloud_first",
    "cloud_only",
    "hybrid",
    "offline",
)
AI_STAGES = ("analysis", "resolution", "verification")


def adaptive_route(mode, stage, supported, known, local_configured, cloud_configured):
    if mode not in AI_MODES or stage not in AI_STAGES:
        raise ValueError("Invalid routing policy")
    if mode == "offline":
        order, reason = [], "offline_no_llm"
    elif mode == "local_only":
        order, reason = ["local"], "local_only"
    elif mode == "cloud_only":
        order, reason = ["cloud"], "cloud_only"
    elif mode == "cloud_first":
        order, reason = ["cloud", "local"], "explicit_cloud_first"
    elif mode == "hybrid" and stage != "verification" and not supported and not known:
        order, reason = ["cloud", "local"], "unclassified_incident"
    else:
        order, reason = ["local", "cloud"], "local_evidence_preferred"
    available = {"local": local_configured, "cloud": cloud_configured}
    return {"backends": [name for name in order if available[name]], "reason": reason}


def adaptive_report_valid(report):
    return (
        isinstance(report, str)
        and 12 <= len(report.strip()) <= 24000
        and not report.strip().startswith("Diagnostika nedokončená:")
    )
