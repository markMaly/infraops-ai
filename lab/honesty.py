"""Isolated-lab acceptance honesty rules.

Lab results are never production PASS. Recovery requires an independent
observation; a remediator command exit code is not recovery evidence.
"""
from __future__ import annotations

from typing import Any, Mapping

ACCEPTANCE_SCOPE = "isolated_lab"
PRODUCTION_GO = False
LAB_PASS = "LAB_PASS"
LAB_FAIL = "LAB_FAIL"
NOT_EXECUTED = "NOT_EXECUTED"
UNAVAILABLE = "UNAVAILABLE"
ALLOWED_RESULTS = frozenset({LAB_PASS, LAB_FAIL, NOT_EXECUTED, UNAVAILABLE})
FORBIDDEN_RESULT_LABELS = frozenset(
    {
        "PASS",
        "PASSED",
        "production PASS",
        "PRODUCTION_PASS",
        "production_pass",
        "PROD_PASS",
    }
)
INDEPENDENT_SOURCES = frozenset(
    {
        "http_observe",
        "dns_query",
        "redis_ping",
        "prometheus_query",
        "loki_ready",
        "grafana_health",
        "container_inspect",
        "rtt_probe",
        "packet_probe",
    }
)


def recovery_verified(evidence: Mapping[str, Any] | None) -> bool:
    """Return True only when an independent observer saw a healthy resource.

    ``remediator_exit_code`` is recorded for diagnostics and is ignored as
    proof of recovery. Missing, remediator-only, or unhealthy observations
    fail closed.
    """
    if not isinstance(evidence, Mapping):
        return False
    source = evidence.get("source")
    if source not in INDEPENDENT_SOURCES:
        return False
    if evidence.get("observed_by") != "independent_observer":
        return False
    if evidence.get("healthy") is not True:
        return False
    if evidence.get("used_remediator_exit_code") is True:
        return False
    return True


def lab_result(*, executed: bool, passed: bool, blocked: str | None = None) -> str:
    if blocked:
        return UNAVAILABLE if blocked == UNAVAILABLE else NOT_EXECUTED
    if not executed:
        return NOT_EXECUTED
    return LAB_PASS if passed else LAB_FAIL


def assert_honest_report(report: Mapping[str, Any]) -> None:
    if report.get("acceptance_scope") != ACCEPTANCE_SCOPE:
        raise ValueError("lab report must keep acceptance_scope=isolated_lab")
    if report.get("production_go") is not False:
        raise ValueError("lab report must keep production_go=false")
    if report.get("production_pass") is not False:
        raise ValueError("lab report must not claim production_pass")
    result = report.get("result")
    if result in FORBIDDEN_RESULT_LABELS:
        raise ValueError(f"forbidden production-style result label: {result}")
    if result not in ALLOWED_RESULTS:
        raise ValueError(f"unsupported lab result: {result}")
    for row in report.get("scenarios") or ():
        label = row.get("result")
        if label in FORBIDDEN_RESULT_LABELS:
            raise ValueError(f"forbidden scenario result label: {label}")
        if label not in ALLOWED_RESULTS:
            raise ValueError(f"unsupported scenario result: {label}")
        recovery = row.get("recovery")
        if isinstance(recovery, Mapping) and recovery.get("claimed") is True:
            if not recovery_verified(recovery.get("observation")):
                raise ValueError(
                    f"{row.get('id')}: recovery claimed without independent observation"
                )
            if recovery.get("based_on_remediator_exit_code") is True:
                raise ValueError(
                    f"{row.get('id')}: recovery must not be based on remediator exit code"
                )
