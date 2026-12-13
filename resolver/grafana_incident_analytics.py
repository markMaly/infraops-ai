"""UX-19 — evidence-based incident analytics only (no fabricated MTTD/MTTR)."""
from __future__ import annotations

import time
from typing import Any


def _grafana_analytics_finite(value: Any) -> float | None:
    if type(value) not in (int, float):
        return None
    v = float(value)
    if v != v:  # NaN
        return None
    return v


def compute_incident_analytics(
    rows: list[dict[str, Any]] | None,
    *,
    now: float | None = None,
    min_samples: int = 3,
) -> dict[str, Any]:
    """Compute MTTD/MTTR-style metrics only when episode evidence is sufficient.

    Insufficient evidence → explicit unavailable, never invented numbers.
    """
    now = time.time() if now is None else float(now)
    if not isinstance(rows, list):
        return {
            "ok": False,
            "authority": "none",
            "invented_data": False,
            "evidence": "unavailable",
            "mttr_seconds": None,
            "mttd_seconds": None,
            "sample_size": 0,
            "status": "insufficient_evidence",
        }

    mttr_samples: list[float] = []
    mttd_samples: list[float] = []
    verified_recoveries = 0
    grafana_resolved_only = 0
    firing = 0
    unsupported = 0

    for row in rows:
        if not isinstance(row, dict):
            continue
        resolver = row.get("resolver") if isinstance(row.get("resolver"), dict) else {}
        if str(resolver.get("grafana") or "").lower() == "firing":
            firing += 1
        tags = row.get("visibility_tags") if isinstance(row.get("visibility_tags"), list) else []
        if "no_remediation_adapter" in tags:
            unsupported += 1
        if row.get("independently_verified") is True:
            verified_recoveries += 1

        started = _grafana_analytics_finite(resolver.get("started")) or _grafana_analytics_finite(row.get("created"))
        updated = _grafana_analytics_finite(row.get("updated")) or _grafana_analytics_finite(resolver.get("last_received"))
        phase = str(resolver.get("phase") or "").lower()
        grafana = str(resolver.get("grafana") or "").lower()

        if phase == "resolved" and started is not None and updated is not None and updated >= started:
            mttr_samples.append(updated - started)
        elif grafana == "resolved" and phase != "resolved":
            grafana_resolved_only += 1

        # MTTD: first journal diagnosing entry vs case start when present.
        journal = row.get("resolver_journal")
        if isinstance(journal, list) and started is not None:
            diag_ts = None
            for entry in journal:
                if not isinstance(entry, dict):
                    continue
                if str(entry.get("phase") or "") in ("diagnosing", "detected"):
                    ts = _grafana_analytics_finite(entry.get("ts"))
                    if ts is not None:
                        diag_ts = ts if diag_ts is None else min(diag_ts, ts)
            if diag_ts is not None and diag_ts >= started:
                mttd_samples.append(diag_ts - started)

        episodes = row.get("episodes")
        if isinstance(episodes, list):
            for ep in episodes:
                if not isinstance(ep, dict):
                    continue
                es = _grafana_analytics_finite(ep.get("started"))
                ee = _grafana_analytics_finite(ep.get("ended"))
                outcome = str(ep.get("outcome") or "")
                if es is not None and ee is not None and ee >= es and outcome in (
                    "resolved",
                    "verified",
                    "independently_verified",
                    "verified_recovery",
                ):
                    mttr_samples.append(ee - es)

    def _avg(samples: list[float]) -> dict[str, Any]:
        if len(samples) < min_samples:
            return {
                "value_seconds": None,
                "sample_size": len(samples),
                "status": "insufficient_evidence",
                "required_samples": min_samples,
            }
        return {
            "value_seconds": sum(samples) / len(samples),
            "sample_size": len(samples),
            "status": "observed",
            "required_samples": min_samples,
        }

    mttr = _avg(mttr_samples)
    mttd = _avg(mttd_samples)
    return {
        "ok": True,
        "authority": "none",
        "invented_data": False,
        "evidence": "incidents_list+episodes+journal",
        "observed_at": now,
        "mttr": mttr,
        "mttd": mttd,
        # Back-compat flat fields — null when insufficient.
        "mttr_seconds": mttr["value_seconds"],
        "mttd_seconds": mttd["value_seconds"],
        "sample_size": max(mttr["sample_size"], mttd["sample_size"]),
        "counts": {
            "rows": len(rows),
            "firing": firing,
            "unsupported_or_no_adapter": unsupported,
            "independently_verified": verified_recoveries,
            "grafana_resolved_without_repair": grafana_resolved_only,
        },
        "status": (
            "observed"
            if mttr["status"] == "observed" or mttd["status"] == "observed"
            else "insufficient_evidence"
        ),
        "note_sk": (
            "Metriky len z evidencie epizód/žurnálu — pri nedostatku vzoriek sa nevymýšľajú."
        ),
    }
