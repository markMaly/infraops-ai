"""Verification for the isolated Compose project only."""
from __future__ import annotations

import uuid
from typing import Mapping, Sequence

from lab.gates import monitoring_scrape_recovered
from resolver.application.ports.self_healing import HealIndependentProbePort
from resolver.domain.contracts.self_healing import HealVerifyResult
from resolver.infrastructure.adapters.self_healing_lab import (
    PROBES_BY_SUBJECT, LabComposeControl, LabLiveHealProbeCollector, wait_until,
)


class ComposeRecoveryVerifier:
    """Resolve probes from the lab catalog, never from a remediation request."""

    def __init__(self) -> None:
        self._control = LabComposeControl()
        self._collector = LabLiveHealProbeCollector(self._control)
        self.last_collection = None

    def verify(
        self, *, plan_id: str, expected_probes: Sequence[str],
        observed_probes: Mapping[str, object] | None = None,
        http_status_ok: bool | None = None, emergency_stop: bool = False,
        independent_observer: HealIndependentProbePort | None = None,
        subject: str = "", probe_binding: Mapping[str, object] | None = None,
    ) -> HealVerifyResult:
        self.last_collection = None

        def result(reason: str, verified: bool = False) -> HealVerifyResult:
            return HealVerifyResult(
                id=f"hver_{uuid.uuid4().hex}", plan_id=plan_id, verified=verified,
                reason=reason, independent_evidence=verified, http_status_ok=http_status_ok,
            )

        if emergency_stop:
            return result("emergency_stop")
        required = PROBES_BY_SUBJECT.get(subject)
        if not required or tuple(expected_probes) != required or probe_binding is not None:
            return result("lab_target_mismatch")
        if independent_observer is None:
            return result("independent_observer_required")

        args = dict(plan_id=plan_id, subject=subject, expected_probes=required)

        def matches(row: Mapping[str, object]) -> bool:
            values = row.get("observed")
            return (
                row.get("plan_id") == plan_id and row.get("subject") == subject
                and row.get("fabricated") is False and isinstance(values, Mapping)
                and all(values.get(key) == "ok" for key in required)
            )

        def check() -> bool:
            live = dict(self._collector.collect(**args))
            self.last_collection = live
            if not matches(live) or live.get("reachable") is not True or live.get("snapshot_status") != "healthy":
                return False
            if subject == "prometheus":
                scrape = self._control.observe(
                    "prometheus", "--url", "http://prometheus:9090",
                    "--expr", 'lab_up{service="http-a"}',
                )
                live["scrape"] = scrape
                if not monitoring_scrape_recovered(scrape):
                    return False
            return True

        if not wait_until(check, timeout=15):
            return result("lab_probe_failed")
        second = independent_observer.observe(**args)
        if not isinstance(second, Mapping) or not matches(second):
            return result("lab_observer_disagreement")
        return result("independent_recovery_probe_ok", True)
