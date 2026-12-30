"""Fidelity / divergence metrics — twin vs telemetry (read-only).

Twin never invents enrollment/fencing green. Missing evidence lowers score.
"""
from __future__ import annotations

from typing import Mapping, Sequence

from resolver.domain.contracts.twin import TwinAssetState, TwinConfidence


def _norm_health(value: object) -> str:
    text = str(value or "unknown").strip().lower()
    if text in ("ok", "up", "healthy", "online"):
        return "healthy"
    if text in ("degraded", "warn", "warning"):
        return "degraded"
    if text in ("unhealthy", "down", "critical", "error", "offline"):
        return "unhealthy"
    if text in ("stale",):
        return "stale"
    return "unknown"


def divergence_score(
    twin_assets: Sequence[TwinAssetState],
    telemetry: Mapping[str, Mapping[str, object]] | None,
) -> dict[str, object]:
    """Compare twin health/confidence to read-only telemetry by adapter_id/name.

    Returns score in [0,1]. Unmatched / unknown telemetry never upgrades twin
    to healthy — they increase divergence.
    """
    rows = list(twin_assets)
    tel = telemetry or {}
    if not rows:
        return {
            "fidelity_score": 0.0,
            "compared": 0,
            "matched": 0,
            "diverged": 0,
            "missing_telemetry": 0,
            "invented_enrollment_green": False,
            "authority": "none",
            "physical_writes": False,
        }

    matched = 0
    diverged = 0
    missing = 0
    details: list[dict[str, object]] = []

    for state in rows:
        key = state.adapter_id or state.asset.name
        obs = tel.get(key) or tel.get(state.asset.name) or tel.get(state.asset.id)
        if not isinstance(obs, Mapping):
            missing += 1
            # Unknown telemetry: twin claiming healthy with observed confidence is divergence.
            if state.health == "healthy" and state.confidence == "observed":
                diverged += 1
                details.append(
                    {
                        "asset_id": state.asset.id,
                        "reason": "healthy_without_telemetry",
                        "twin_health": state.health,
                        "twin_confidence": state.confidence,
                    }
                )
            continue

        tel_health = _norm_health(obs.get("status") or obs.get("health"))
        tel_conf = str(obs.get("confidence") or obs.get("confidence_class") or "unknown")
        if tel_conf not in ("observed", "inferred", "stale", "unknown"):
            tel_conf = "unknown"

        # Never treat missing/unknown telemetry as green enrollment.
        if tel_health == "unknown" and state.health == "healthy":
            diverged += 1
            details.append(
                {
                    "asset_id": state.asset.id,
                    "reason": "twin_healthy_telemetry_unknown",
                    "twin_health": state.health,
                    "telemetry_health": tel_health,
                }
            )
            continue

        # DT-FIDELITY-CONF: missing/unknown telemetry confidence is not a match.
        # Health agreement with unknown confidence must not score fidelity 1.0.
        if tel_conf == "unknown":
            diverged += 1
            details.append(
                {
                    "asset_id": state.asset.id,
                    "reason": "telemetry_confidence_unknown",
                    "twin_health": state.health,
                    "telemetry_health": tel_health,
                    "twin_confidence": state.confidence,
                    "telemetry_confidence": tel_conf,
                }
            )
            continue

        if state.health == tel_health or (
            state.confidence in ("stale", "unknown") and tel_health in ("stale", "unknown")
        ):
            matched += 1
        else:
            diverged += 1
            details.append(
                {
                    "asset_id": state.asset.id,
                    "reason": "health_mismatch",
                    "twin_health": state.health,
                    "telemetry_health": tel_health,
                    "twin_confidence": state.confidence,
                    "telemetry_confidence": tel_conf,
                }
            )

    compared = matched + diverged
    score = round(matched / compared, 4) if compared else 0.0
    # Penalty for missing telemetry coverage.
    coverage = (len(rows) - missing) / len(rows)
    fidelity = round(score * coverage, 4)

    return {
        "fidelity_score": fidelity,
        "agreement_score": score,
        "coverage": round(coverage, 4),
        "compared": compared,
        "matched": matched,
        "diverged": diverged,
        "missing_telemetry": missing,
        "details": details[:50],
        "invented_enrollment_green": False,
        "authority": "none",
        "physical_writes": False,
    }


def confidence_histogram(assets: Sequence[TwinAssetState]) -> dict[str, int]:
    hist: dict[str, int] = {"observed": 0, "inferred": 0, "stale": 0, "unknown": 0}
    for state in assets:
        conf: TwinConfidence = state.confidence
        hist[conf] = hist.get(conf, 0) + 1
    return hist
