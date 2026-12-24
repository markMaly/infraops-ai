"""Phase 5 Network Intelligence use cases — observe-first, authority=none.

Reuses existing wan_policy_brief / config drift / hidden_problem / site substrates.
Projects typed events onto the Phase 2 SqliteEventStore (no competing bus).

INT-002: Twin/Memory adapters are DI-injected. When wired with satisfied contracts
they return evidence-based path-loss / cascade / history / RCA. When absent,
surfaces are honest unavailable — never fabricated, never mutating.
``path_loss_context`` remains the public E2E method name used by Integration.
"""
from __future__ import annotations

import time
from typing import Any, Mapping, Sequence

from resolver.application.ports.network_intelligence import (
    MemoryNetworkRetrievePort,
    NetworkCollectorPort,
    NetworkEventStorePort,
    TwinNetworkContextPort,
)
from resolver.application.use_cases.wan_policy_brief import wan_policy_brief
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.network_intelligence import (
    DRIFT_PROPERTY_KINDS,
    INTEGRATION_SURFACES,
    KNOWN_SITES,
    NETWORK_EVENT_TYPES,
    NETWORK_SCHEMA_VERSION,
    CrossDeviceCascadeResult,
    DependencySurfaceStatus,
    DriftPropertyAdvisory,
    DriftRecurrenceResult,
    HiddenProblemSurface,
    HistoricalWanIncidentsResult,
    NetworkDependencyRcaResult,
    NetworkIntelligenceSnapshot,
    NetworkLink,
    NetworkNode,
    TopologyComposeResult,
    WanPathLossResult,
    WanPolicyAdvisory,
    unavailable_integration_statuses,
)
from resolver.hidden_problem_detection import detect_hidden_problems
from resolver.mikrotik_config_drift_recovery import evaluate_config_drift
from resolver.site_architecture import site_architecture_enrollment

_ALLOWED_EVIDENCE = frozenset(
    ("synthetic", "hermetic", "observed", "enrolled", "unavailable", "policy", "unknown")
)
_INVENTED_TRUE = frozenset(("true", "1", "yes", "y"))


def _invented_flag(value: Any) -> bool:
    if value is True:
        return True
    if isinstance(value, str) and value.strip().lower() in _INVENTED_TRUE:
        return True
    if value in (1,):
        return True
    return False


def _collector_inventory(
    collector: NetworkCollectorPort | None,
) -> dict[str, Mapping[str, Any]]:
    """Independent collector inventory. Never treat collect(target=caller) as proof."""
    if collector is None:
        return {}
    listing = getattr(collector, "list_observed", None)
    if not callable(listing):
        return {}
    try:
        rows = listing()
    except Exception:
        return {}
    inventory: dict[str, Mapping[str, Any]] = {}
    for row in rows or ():
        if not isinstance(row, Mapping):
            continue
        ident = str(row.get("identity") or row.get("id") or "").strip()
        if not ident:
            continue
        if row.get("invented_data") is True:
            continue
        if row.get("evidence") is not True and row.get("attested") is not True:
            continue
        inventory[ident] = row
    return inventory


def _collector_attestation(
    inventory: Mapping[str, Mapping[str, Any]], identity: str
) -> str | None:
    """Admit only identities the collector independently listed."""
    row = inventory.get(str(identity))
    if row is None:
        return None
    observed_id = str(row.get("identity") or row.get("id") or "").strip()
    if observed_id != str(identity):
        return None
    if row.get("enrolled") is True:
        return "enrolled"
    status = str(row.get("status") or "observed").lower()
    if status in {"unavailable", "missing", "unknown"}:
        return None
    return "observed"


_CALLER_EVIDENCE = frozenset(("synthetic", "hermetic", "unavailable", "policy", "unknown"))


def _require_project_evidence_class(raw: Any, payload: Mapping[str, Any] | None) -> str:
    value = str(raw or "hermetic")
    if value not in _ALLOWED_EVIDENCE:
        raise ValueError("evidence_class_invalid")
    # Caller-asserted observed/enrolled is never promoted, even with fake evidence_ids.
    if value in {"observed", "enrolled"}:
        raise ValueError("caller_asserted_observed_forbidden")
    if value not in _CALLER_EVIDENCE:
        raise ValueError("evidence_class_invalid")
    _ = payload
    return value


class NetworkIntelligenceService:
    """Application service for Phase 5 network slices + INT-002 integration."""

    def __init__(
        self,
        *,
        event_store: NetworkEventStorePort | None = None,
        twin: TwinNetworkContextPort | None = None,
        memory: MemoryNetworkRetrievePort | None = None,
        collector: NetworkCollectorPort | None = None,
    ) -> None:
        self._store = event_store
        self._twin = twin
        self._memory = memory
        self._collector = collector
        self._projected = 0

    def compose_topology(
        self,
        *,
        sites: Sequence[Mapping[str, Any]] | Sequence[str] | None,
        observations: Sequence[Mapping[str, Any]] | None,
        now: float | None = None,
    ) -> TopologyComposeResult:
        """Invent-refuse topology compose for known sites (Bernolákovo/Malachov)."""
        stamp = time.time() if now is None else float(now)
        required = ("bernolakovo", "malachov")

        site_rows: list[Mapping[str, Any]] = []
        if sites is None:
            enrollment: list[Mapping[str, Any]] = []
        elif sites and isinstance(sites[0], str):
            # Bare site ids — treat as identity-only enrollment request.
            enrollment = [
                {
                    "site_id": str(s).strip().lower(),
                    "display_name": str(s),
                    "role": {
                        "bernolakovo": "primary",
                        "malachov": "secondary",
                        "shared": "shared",
                    }.get(str(s).strip().lower(), "primary"),
                    "cidr_hints": [],
                }
                for s in sites  # type: ignore[union-attr]
            ]
        else:
            enrollment = list(sites)  # type: ignore[arg-type]

        try:
            if enrollment:
                site_rows = site_architecture_enrollment(enrollment)
        except ValueError:
            # Fail closed: invalid enrollment → unavailable, never invent sites.
            return TopologyComposeResult(
                sites=(),
                nodes=(),
                links=(),
                missing_sites=required,
                status="unavailable",
                reason="site_enrollment_invalid",
                observed_at=stamp,
            )

        present = {str(row.get("site_id") or "").lower() for row in site_rows}
        missing = tuple(s for s in required if s not in present)

        if observations is None:
            return TopologyComposeResult(
                sites=tuple(sorted(present)),
                nodes=(),
                links=(),
                missing_sites=missing,
                status="unavailable",
                reason="observations_unavailable",
                observed_at=stamp,
            )

        nodes: list[NetworkNode] = []
        pending_links: list[tuple[str, str, str, str, str]] = []
        inventory = _collector_inventory(self._collector)
        for row in observations:
            if not isinstance(row, Mapping):
                continue
            if _invented_flag(row.get("invented_data")):
                # Invent-refuse: skip fabricated rows, including string "true".
                continue
            identity = row.get("identity") or row.get("device_id") or row.get("id")
            if not identity:
                continue
            evidence = _collector_attestation(inventory, str(identity))
            if evidence is None:
                # Caller-named identities are not observed merely because collect() echoes evidence=True.
                continue
            status = str(row.get("status") or "unknown").lower()
            if status in {"unavailable", "missing", "unknown"}:
                evidence = "unavailable"
            site_id = row.get("site_id")
            if site_id is not None:
                site_id = str(site_id).strip().lower()
                if site_id not in KNOWN_SITES:
                    # Unknown site → do not invent; mark node without site.
                    site_id = None
            try:
                nodes.append(
                    NetworkNode(
                        identity=str(identity),
                        site_id=site_id,
                        kind=str(row.get("kind") or row.get("family") or "unknown"),
                        status=status or "unknown",
                        evidence_class=evidence,  # type: ignore[arg-type]
                        invented_data=False,
                    )
                )
            except ValueError:
                continue

            src = row.get("link_source")
            dst = row.get("link_target")
            if src and dst and src != dst:
                pending_links.append(
                    (
                        str(src),
                        str(dst),
                        str(row.get("link_type") or "unknown"),
                        str(row.get("link_status") or "unknown"),
                        evidence,
                    )
                )

        observed_ids = {n.identity for n in nodes}
        links: list[NetworkLink] = []
        for src, dst, link_type, link_status, evidence in pending_links:
            if src not in observed_ids or dst not in observed_ids:
                # Dangling endpoints are refused — never invent the missing node.
                continue
            try:
                links.append(
                    NetworkLink(
                        source=src,
                        target=dst,
                        link_type=link_type,
                        status=link_status,
                        evidence_class=evidence,  # type: ignore[arg-type]
                        invented_data=False,
                    )
                )
            except ValueError:
                continue

        if missing and not nodes:
            status = "unavailable"
            reason = "required_sites_missing"
        elif missing:
            status = "partial"
            reason = "required_sites_partial"
        elif not nodes:
            status = "unknown"
            reason = "no_observed_nodes"
        else:
            status = "ok"
            reason = ""

        result = TopologyComposeResult(
            sites=tuple(sorted(present)),
            nodes=tuple(nodes),
            links=tuple(links),
            missing_sites=missing,
            status=status,  # type: ignore[arg-type]
            reason=reason,
            observed_at=stamp,
        )
        node_ids = tuple(sorted(n.identity for n in result.nodes))
        link_ids = tuple(sorted(f"{lnk.source}->{lnk.target}" for lnk in result.links))
        attested = any(n.evidence_class in {"observed", "enrolled"} for n in result.nodes)
        compose_evidence = (
            "unavailable"
            if status == "unavailable"
            else "observed"
            if attested and any(n.evidence_class == "observed" for n in result.nodes)
            else "enrolled"
            if attested
            else "unknown"
        )
        self._project_event(
            type="network.topology_compose",
            source="network_intelligence",
            subject="topology",
            observed_at=stamp,
            evidence_class=compose_evidence,
            payload={
                "status": result.status,
                "site_count": len(result.sites),
                "node_count": len(result.nodes),
                "link_count": len(result.links),
                "missing_sites": list(result.missing_sites),
                "invented_data": False,
                "authority": "none",
                "observed": compose_evidence == "observed",
                "collector_attested": attested,
                "evidence_ids": list(node_ids),
            },
            idempotency_key=(
                "network.topology_compose:"
                + ",".join(result.sites)
                + ":"
                + ",".join(node_ids)
                + ":"
                + ",".join(link_ids)
                + ":"
                + result.status
            ),
        )
        return result

    def wan_brief(
        self,
        *,
        probes: Any = None,
        enrollment: list | None = None,
        multiwan_snapshot: dict | None = None,
        preferred: str | None = None,
        failover: str | None = None,
        now: float | None = None,
    ) -> WanPolicyAdvisory:
        """JI-06 — consume wan_policy_brief; never invoke Multi-WAN V10 mutate."""
        stamp = time.time() if now is None else float(now)

        raw = wan_policy_brief(
            probes=probes,
            preferred=preferred,
            failover=failover,
            enrollment=enrollment,
            multiwan_snapshot=multiwan_snapshot,
        )
        if raw.get("overwrites_multiwan_v10") is True:
            raise RuntimeError("wan_brief_claimed_v10_overwrite")
        if raw.get("execution_authorization") is True:
            raise RuntimeError("wan_brief_claimed_execution")

        advisory = WanPolicyAdvisory(
            preferred_wan=raw.get("preferred_wan"),
            failover_wan=raw.get("failover_wan"),
            active_wan=raw.get("active_wan"),
            policy_source=str(raw.get("policy_source") or "unknown"),
            claims=tuple(raw.get("claims") or ()),
            overwrites_multiwan_v10=False,
            authority="none",
            execution_authorization=False,
            invented_data=bool(raw.get("invented_data")),
            physical_writes=False,
            observed_at=stamp,
            ok=bool(raw.get("ok", True)),
        )
        self._project_event(
            type="wan.policy_brief",
            source="network_intelligence",
            subject=str(advisory.active_wan or advisory.preferred_wan or "wan"),
            observed_at=stamp,
            evidence_class="hermetic" if advisory.invented_data else "policy",
            payload={
                "feature": "JI-06",
                "overwrites_multiwan_v10": False,
                "execution_authorization": False,
                "policy_source": advisory.policy_source,
                "authority": "none",
            },
        )
        return advisory

    def drift_advisories(
        self,
        *,
        enrollment: Sequence[Mapping[str, Any]],
        observed: Mapping[str, Any],
        approved: Mapping[str, Any],
        now: float | None = None,
    ) -> tuple[DriftPropertyAdvisory, ...]:
        """JI-07 — property-level advisories only; never full-config restore."""
        stamp = time.time() if now is None else float(now)

        evaluated = evaluate_config_drift(list(enrollment), dict(observed), dict(approved))
        if evaluated.get("full_config_overwrite") is True:
            raise RuntimeError("drift_claimed_full_config_overwrite")

        advisories: list[DriftPropertyAdvisory] = []
        for item in evaluated.get("blocked") or []:
            if not isinstance(item, Mapping):
                continue
            kind = str(item.get("kind") or "")
            if kind not in DRIFT_PROPERTY_KINDS:
                continue
            advisories.append(
                DriftPropertyAdvisory(
                    device=str(item["device"]),
                    property_id=str(item["property_id"]),
                    kind=kind,
                    observed=item.get("observed"),
                    approved=item.get("approved"),
                    action="blocked",
                    reason=str(item.get("reason") or "blocked"),
                    full_config_overwrite=False,
                    automatic_restore=False,
                    observed_at=stamp,
                )
            )
        for item in evaluated.get("repairs") or []:
            if not isinstance(item, Mapping):
                continue
            kind = str(item.get("kind") or "")
            if kind not in DRIFT_PROPERTY_KINDS:
                continue
            # Phase 5: demote automatic repairs to advisory — no apply path.
            advisories.append(
                DriftPropertyAdvisory(
                    device=str(item["device"]),
                    property_id=str(item["property_id"]),
                    kind=kind,
                    observed=item.get("observed"),
                    approved=item.get("approved"),
                    action="advisory",
                    reason="property_level_advisory_only",
                    full_config_overwrite=False,
                    automatic_restore=False,
                    observed_at=stamp,
                )
            )

        for adv in advisories:
            self._project_event(
                type="drift.property_advisory",
                source="network_intelligence",
                subject=f"{adv.device}:{adv.property_id}",
                observed_at=stamp,
                evidence_class="policy",
                payload={
                    "feature": "JI-07",
                    "kind": adv.kind,
                    "action": adv.action,
                    "full_config_overwrite": False,
                    "automatic_restore": False,
                    "authority": "none",
                    "execution_authorization": False,
                },
            )
        return tuple(advisories)

    # --- INT-002: Twin + Memory integration (mutations remain disabled) ---

    def wan_path_loss(
        self, *, wan_path: str, now: float | None = None
    ) -> WanPathLossResult:
        stamp = time.time() if now is None else float(now)
        if self._twin is None:
            return WanPathLossResult(
                wan_path=wan_path,
                origin_asset_id=None,
                affected_asset_ids=(),
                cascading_depth=0,
                risk="unknown",
                readiness="unavailable",
                reason="twin_adapter_not_wired",
                observed_at=stamp,
            )
        result = self._twin.path_loss_context(wan_path=wan_path, now=stamp)
        if result.physical_writes or result.execution_authorization:
            raise RuntimeError("path_loss_claimed_mutation")
        return result

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> WanPathLossResult:
        """Public E2E/Integration alias — same contract as ``wan_path_loss``."""
        return self.wan_path_loss(wan_path=wan_path, now=now)

    def cross_device_cascade(
        self, *, origin: str, now: float | None = None
    ) -> CrossDeviceCascadeResult:
        stamp = time.time() if now is None else float(now)
        if self._twin is None:
            return CrossDeviceCascadeResult(
                origin=origin,
                origin_asset_id=None,
                affected_asset_ids=(),
                cascading_depth=0,
                risk="unknown",
                readiness="unavailable",
                reason="twin_adapter_not_wired",
                observed_at=stamp,
            )
        result = self._twin.cascade_wan_context(origin=origin, now=stamp)
        if result.physical_writes or result.execution_authorization:
            raise RuntimeError("cascade_claimed_mutation")
        return result

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> CrossDeviceCascadeResult:
        """Public Integration alias — same contract as ``cross_device_cascade``."""
        return self.cross_device_cascade(origin=origin, now=now)

    def historical_wan_incidents(
        self, *, fingerprint: str, now: float | None = None
    ) -> HistoricalWanIncidentsResult:
        stamp = time.time() if now is None else float(now)
        if self._memory is None:
            return HistoricalWanIncidentsResult(
                fingerprint=fingerprint,
                incidents=(),
                readiness="unavailable",
                reason="memory_adapter_not_wired",
                observed_at=stamp,
            )
        result = self._memory.wan_incident_history(fingerprint=fingerprint, now=stamp)
        if result.invented_data or result.execution_authorization:
            raise RuntimeError("wan_history_claimed_invent_or_exec")
        return result

    def config_drift_recurrence(
        self, *, device: str, property_id: str, now: float | None = None
    ) -> DriftRecurrenceResult:
        stamp = time.time() if now is None else float(now)
        if self._memory is None:
            return DriftRecurrenceResult(
                device=device,
                property_id=property_id,
                occurrences=(),
                support_count=0,
                readiness="unavailable",
                reason="memory_adapter_not_wired",
                observed_at=stamp,
            )
        result = self._memory.drift_recurrence(
            device=device, property_id=property_id, now=stamp
        )
        if result.invented_data or result.execution_authorization:
            raise RuntimeError("drift_recurrence_claimed_invent_or_exec")
        return result

    def network_dependency_rca(
        self,
        *,
        incident_id: str,
        symptom_asset_ids: Sequence[str],
        unhealthy_asset_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> NetworkDependencyRcaResult:
        stamp = time.time() if now is None else float(now)
        symptoms = tuple(str(s) for s in symptom_asset_ids if str(s).strip())
        if self._twin is None:
            return NetworkDependencyRcaResult(
                incident_id=incident_id,
                symptom_asset_ids=symptoms,
                hypotheses=(),
                readiness="unavailable",
                reason="twin_adapter_not_wired",
                observed_at=stamp,
            )
        result = self._twin.network_dependency_rca(
            incident_id=incident_id,
            symptom_asset_ids=symptoms,
            unhealthy_asset_ids=unhealthy_asset_ids,
            now=stamp,
        )
        if result.physical_writes or result.execution_authorization or result.invented_data:
            raise RuntimeError("network_rca_claimed_mutation_or_invent")
        return result

    def hidden_problems(
        self,
        *,
        grafana_available: bool | None,
        collector_available: bool | None = None,
        snapshot: Mapping[str, Any] | None = None,
        enrollment: Sequence[Mapping[str, Any]] | None = None,
        observations: Mapping[str, Any] | None = None,
        existing_alert_rules: Sequence[str] | None = None,
        now: float | None = None,
    ) -> HiddenProblemSurface:
        """JI-08 — Grafana/collector unavailable or unknown → not healthy zeros."""
        stamp = time.time() if now is None else float(now)
        grafana_flag = grafana_available if type(grafana_available) is bool else None
        collector_flag = collector_available if type(collector_available) is bool else None

        if grafana_flag is not True:
            reason = (
                "grafana_unavailable"
                if grafana_flag is False
                else "grafana_availability_unknown"
            )
            surface = HiddenProblemSurface(
                status="grafana_unavailable",
                problems=(),
                missing_monitoring_proposals=(),
                grafana_available=grafana_flag,
                collector_available=collector_flag,
                fabricated=False,
                observed_at=stamp,
                reason=reason,
            )
        elif collector_flag is not True:
            reason = (
                "collector_unavailable"
                if collector_flag is False
                else "collector_availability_unknown"
            )
            surface = HiddenProblemSurface(
                status="collector_unavailable",
                problems=(),
                missing_monitoring_proposals=(),
                grafana_available=True,
                collector_available=collector_flag,
                fabricated=False,
                observed_at=stamp,
                reason=reason,
            )
        else:
            hunter_snapshot = snapshot
            if enrollment is not None and observations is not None:
                hunted = detect_hidden_problems(
                    list(enrollment),
                    dict(observations),
                    list(existing_alert_rules or ()),
                )
                hunter_snapshot = {
                    "status": "ok" if not hunted.get("problems") else "problems",
                    "problems": hunted.get("problems") or [],
                    "missing_monitoring_proposals": hunted.get("missing_monitoring_proposals")
                    or [],
                    "fabricated": False,
                    "reason": "hunter",
                }
            if hunter_snapshot is None:
                surface = HiddenProblemSurface(
                    status="unavailable",
                    problems=(),
                    missing_monitoring_proposals=(),
                    grafana_available=True,
                    collector_available=True,
                    fabricated=False,
                    observed_at=stamp,
                    reason="snapshot_unavailable",
                )
            else:
                if hunter_snapshot.get("fabricated") is True:
                    raise ValueError("fabricated_hidden_problems_forbidden")
                problems = tuple(hunter_snapshot.get("problems") or ())
                proposals = tuple(hunter_snapshot.get("missing_monitoring_proposals") or ())
                status = str(hunter_snapshot.get("status") or "ok")
                if status == "ok" and problems:
                    status = "problems"
                surface = HiddenProblemSurface(
                    status=status,
                    problems=problems,  # type: ignore[arg-type]
                    missing_monitoring_proposals=proposals,  # type: ignore[arg-type]
                    grafana_available=True,
                    collector_available=True,
                    fabricated=False,
                    observed_at=stamp,
                    reason=str(hunter_snapshot.get("reason") or ""),
                )

        self._project_event(
            type="hidden.problem_snapshot",
            source="network_intelligence",
            subject="hidden_problems",
            observed_at=stamp,
            evidence_class="unavailable" if surface.status.endswith("unavailable") else "unknown",
            payload={
                "feature": "JI-08",
                "status": surface.status,
                "problem_count": len(surface.problems),
                "fabricated": False,
                "grafana_available": surface.grafana_available,
                "collector_available": surface.collector_available,
                "authority": "none",
            },
        )
        return surface

    def dependency_surfaces(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]:
        """Evidence-driven integration readiness (ready/partial/unavailable)."""
        stamp = time.time() if now is None else float(now)
        by_surface: dict[str, DependencySurfaceStatus] = {
            row.surface: row for row in unavailable_integration_statuses(now=stamp)
        }
        if self._twin is not None:
            for row in self._twin.surface_status(now=stamp):
                by_surface[row.surface] = row
        if self._memory is not None:
            for row in self._memory.surface_status(now=stamp):
                by_surface[row.surface] = row
        return tuple(by_surface[s] for s in INTEGRATION_SURFACES if s in by_surface)

    def project_and_rebuild(
        self,
        *,
        events: Sequence[Mapping[str, Any]],
        now: float | None = None,
    ) -> dict[str, Any]:
        """Append typed network/drift/wan events and rebuild via iter_since (P5-A5)."""
        if self._store is None:
            return {
                "ok": False,
                "reason": "event_store_unavailable",
                "authority": "none",
                "appended": 0,
                "rebuilt": 0,
                "execution_authorization": False,
            }
        stamp = time.time() if now is None else float(now)
        appended = 0
        rejected = 0
        for raw in events:
            etype = str(raw.get("type") or "")
            if etype not in NETWORK_EVENT_TYPES:
                continue
            payload = dict(raw.get("payload") or {})
            try:
                evidence_class = _require_project_evidence_class(
                    raw.get("evidence_class") or "hermetic", payload
                )
            except ValueError:
                # Fail closed: invalid or caller-asserted observed claims are not stored.
                rejected += 1
                continue
            event = infrastructure_event(
                type=etype,
                source=str(raw.get("source") or "network_intelligence"),
                subject=str(raw.get("subject") or "network"),
                observed_at=float(raw.get("observed_at") or stamp),
                evidence_class=evidence_class,  # type: ignore[arg-type]
                authority="none",
                payload=payload,
                idempotency_key=raw.get("idempotency_key"),
            )
            result = self._store.append(event)
            if result.get("appended"):
                appended += 1
                self._projected += 1
            elif result.get("status") == "duplicate":
                appended += 1

        rebuilt = 0
        for event in self._store.iter_since(sequence=0):
            etype = str(event.get("type") or "")
            if etype in NETWORK_EVENT_TYPES:
                # Authority clamp honesty — never promote.
                if event.get("authority") not in ("none", "admission"):
                    raise RuntimeError("rebuild_authority_unclamped")
                rebuilt += 1

        return {
            "ok": rejected == 0,
            "appended": appended,
            "rejected": rejected,
            "rebuilt": rebuilt,
            "reason": "" if rejected == 0 else "evidence_rejected",
            "authority": "none",
            "execution_authorization": False,
            "physical_writes": False,
            "schema_version": NETWORK_SCHEMA_VERSION,
        }

    def snapshot(
        self,
        *,
        sites: Sequence[Mapping[str, Any]] | None,
        observations: Sequence[Mapping[str, Any]] | None,
        wan_probes: Any = None,
        wan_enrollment: list | None = None,
        multiwan_snapshot: dict | None = None,
        drift_enrollment: Sequence[Mapping[str, Any]] | None = None,
        drift_observed: Mapping[str, Any] | None = None,
        drift_approved: Mapping[str, Any] | None = None,
        grafana_available: bool | None = None,
        collector_available: bool | None = None,
        hidden_snapshot: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> NetworkIntelligenceSnapshot:
        stamp = time.time() if now is None else float(now)
        topology = self.compose_topology(sites=sites, observations=observations, now=stamp)
        wan = self.wan_brief(
            probes=wan_probes,
            enrollment=wan_enrollment,
            multiwan_snapshot=multiwan_snapshot,
            now=stamp,
        )
        drift: tuple[DriftPropertyAdvisory, ...] = ()
        if drift_enrollment is not None and drift_observed is not None and drift_approved is not None:
            drift = self.drift_advisories(
                enrollment=drift_enrollment,
                observed=drift_observed,
                approved=drift_approved,
                now=stamp,
            )
        hidden = self.hidden_problems(
            grafana_available=grafana_available,
            collector_available=collector_available,
            snapshot=hidden_snapshot,
            now=stamp,
        )
        return NetworkIntelligenceSnapshot(
            topology=topology,
            wan=wan,
            drift=drift,
            hidden=hidden,
            projected_event_count=self._projected,
            dependency_surfaces=self.dependency_surfaces(now=stamp),
        )

    def _project_event(
        self,
        *,
        type: str,
        source: str,
        subject: str,
        observed_at: float,
        evidence_class: str,
        payload: Mapping[str, Any],
        idempotency_key: str | None = None,
    ) -> None:
        if self._store is None:
            return
        if type not in NETWORK_EVENT_TYPES:
            raise ValueError("network_event_type_unsupported")
        if evidence_class not in _ALLOWED_EVIDENCE:
            raise ValueError("evidence_class_invalid")
        if evidence_class in {"observed", "enrolled"} and payload.get("collector_attested") is not True:
            # Never promote unknown / caller-asserted evidence to observed.
            evidence_class = "unknown"
        event = infrastructure_event(
            type=type,
            source=source,
            subject=subject,
            observed_at=observed_at,
            evidence_class=evidence_class,  # type: ignore[arg-type]
            authority="none",
            payload=dict(payload),
            idempotency_key=idempotency_key,
        )
        result = self._store.append(event)
        if result.get("appended"):
            self._projected += 1


def network_feature_honesty() -> Mapping[str, str]:
    """Phase 5 honesty matrix fragment for docs/audits."""
    return {
        "wan_policy_brief_ji06": "IMPLEMENTED BUT NOT VERIFIED",
        "config_drift_property_ji07": "IMPLEMENTED BUT NOT VERIFIED",
        "hidden_problems_ji08": "IMPLEMENTED BUT NOT VERIFIED",
        "topology_invent_refuse": "IMPLEMENTED BUT NOT VERIFIED",
        "eda_network_projection": "IMPLEMENTED BUT NOT VERIFIED",
        "authority_fail_closed": "IMPLEMENTED BUT NOT VERIFIED",
        "twin_path_loss_sim": "IMPLEMENTED BUT NOT VERIFIED",
        "twin_cascade_wan_context": "IMPLEMENTED BUT NOT VERIFIED",
        "memory_drift_recurrence": "IMPLEMENTED BUT NOT VERIFIED",
        "memory_wan_incident_retrieve": "IMPLEMENTED BUT NOT VERIFIED",
        "network_dependency_rca": "IMPLEMENTED BUT NOT VERIFIED",
        "int002_network_twin_memory": "IMPLEMENTED BUT NOT VERIFIED",
        "phase5_overall": "PARTIAL",
        "physical_execution": "DISABLED",
        "network_mutations": "DISABLED",
        "multiwan_v10_overwrite": "FORBIDDEN",
        "full_config_overwrite": "FORBIDDEN",
        "depends_on_phase3_twin": "YES (TwinDependencyGraph + optional registry)",
        "depends_on_phase4_memory": "YES (SqliteMemoryStore list_by_fingerprint)",
        "runtime_wiring": "bootstrap wire_network_intelligence; unwired → unavailable",
        "base_branch": "main@b7e39a5d",
    }
