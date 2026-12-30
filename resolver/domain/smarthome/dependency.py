"""Correlate smart-home outages to AP/network observe evidence — or unknown."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.domain.contracts.smarthome import (
    SmartHomeDependencySignal,
    new_dependency_signal_id,
)


def correlate_or_unknown(
    enrollment: Sequence[Mapping[str, Any]] | None,
    observations: Mapping[str, Any] | None,
    *,
    now: float | None = None,
) -> tuple[SmartHomeDependencySignal, ...]:
    """Pure correlate — cause only when evidence exists; else unknown."""
    if not isinstance(enrollment, Sequence) or isinstance(enrollment, (str, bytes)):
        return ()
    obs = observations if isinstance(observations, Mapping) else {}
    wifi = obs.get("wifi") if isinstance(obs.get("wifi"), Mapping) else {}
    integrations = obs.get("integrations") if isinstance(obs.get("integrations"), list) else []
    twin = obs.get("twin") if isinstance(obs.get("twin"), Mapping) else {}
    by_device = {
        (i.get("integration"), i.get("device")): i
        for i in integrations
        if isinstance(i, Mapping)
    }

    out: list[SmartHomeDependencySignal] = []
    for spec in enrollment:
        if not isinstance(spec, Mapping):
            continue
        site = str(spec.get("site") or "").strip()
        device = str(spec.get("device") or "").strip()
        depends = str(spec.get("depends_on") or "").strip()
        contract = str(spec.get("recovery_contract") or "fibaro_health").strip()
        if not site or not device or not depends:
            continue

        ap = wifi.get(depends) if isinstance(wifi.get(depends), Mapping) else {}
        integ = by_device.get(("fibaro", device)) or by_device.get(
            (device.split(":", 1)[0], device)
        )
        twin_status = twin.get(device)

        cause_kind = "unknown"
        evidence_ids: list[str] = []
        open_independent = True

        ap_status = str(ap.get("status") or "").upper()
        if ap and ap_status and ap_status not in ("ONLINE", "UP", "OK"):
            # OFFLINE/DOWN/UNKNOWN with AP evidence is a cause, never unknown-success.
            cause_kind = "wireless_ap_unavailable"
            evidence_ids.append(f"wifi:{depends}")
            open_independent = False
        elif isinstance(integ, Mapping) and integ.get("status") == "integration_failed":
            cause_kind = "integration_failed"
            evidence_ids.append(f"integ:{device}")
            open_independent = False
        elif twin_status == "unavailable" and ap_status in ("ONLINE", "UP", "OK"):
            cause_kind = "device_unavailable_with_healthy_ap"
            evidence_ids.append(f"twin:{device}")
            open_independent = True

        out.append(
            SmartHomeDependencySignal(
                id=new_dependency_signal_id(),
                site=site,
                device_id=device,
                depends_on=depends,
                cause_kind=cause_kind,  # type: ignore[arg-type]
                recovery_contract=contract,
                evidence_ids=tuple(evidence_ids),
                open_independent_incident=open_independent,
                observed_at=now,
                evidence_class="hermetic" if evidence_ids else "unavailable",
            )
        )
    return tuple(out)
