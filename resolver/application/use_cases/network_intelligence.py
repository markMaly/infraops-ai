"""Phase 5 Network Intelligence use cases — observe-first, authority=none.

Reuses existing wan_policy_brief / config drift / hidden_problem / site substrates.
Projects typed events onto the Phase 2 SqliteEventStore (no competing bus).
Twin/memory dependent slices report DEPENDENCY_BLOCKED via frozen ports.
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from resolver.application.ports.network_intelligence import (
    FullConfigRestorePort,
    MemoryNetworkRetrievePort,
    MultiWanMutatePort,
    NetworkEventStorePort,
    TwinNetworkContextPort,
)
from resolver.application.use_cases.wan_policy_brief import wan_policy_brief
from resolver.domain.contracts.events import infrastructure_event
from resolver.domain.contracts.network_intelligence import (
    DEPENDENCY_BLOCKED_SURFACES,
    DRIFT_PROPERTY_KINDS,
    KNOWN_SITES,
    NETWORK_EVENT_TYPES,
    NETWORK_SCHEMA_VERSION,
    DependencySurfaceStatus,
    DriftPropertyAdvisory,
    HiddenProblemSurface,
    NetworkIntelligenceSnapshot,
    NetworkLink,
    NetworkNode,
    TopologyComposeResult,
    WanPolicyAdvisory,
    dependency_blocked_statuses,
)
from resolver.mikrotik_config_drift_recovery import evaluate_config_drift
from resolver.site_architecture import site_architecture_enrollment


@dataclass
class _CountingMutateProbe:
    """Hermetic probe — records mutate attempts; never performs them."""

    calls: list[Mapping[str, Any]]

    def mutate_v10(self, **kwargs: Any) -> Mapping[str, Any]:
        self.calls.append(dict(kwargs))
        raise RuntimeError("multiwan_v10_mutate_forbidden")


@dataclass
class _CountingRestoreProbe:
    """Hermetic probe — records full-config restore attempts; never performs them."""

    calls: list[Mapping[str, Any]]

    def restore_full_config(self, **kwargs: Any) -> Mapping[str, Any]:
        self.calls.append(dict(kwargs))
        raise RuntimeError("full_config_restore_forbidden")


class BlockedTwinNetworkContext:
    """Frozen Phase 3 twin port — always DEPENDENCY_BLOCKED."""

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> DependencySurfaceStatus:
        return dependency_blocked_statuses(now=now)[0]

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> DependencySurfaceStatus:
        statuses = dependency_blocked_statuses(now=now)
        return next(s for s in statuses if s.surface == "twin_cascade_wan_context")


class BlockedMemoryNetworkRetrieve:
    """Frozen Phase 4 memory port — always DEPENDENCY_BLOCKED."""

    def drift_recurrence(
        self, *, device: str, property_id: str, now: float | None = None
    ) -> DependencySurfaceStatus:
        statuses = dependency_blocked_statuses(now=now)
        return next(s for s in statuses if s.surface == "memory_drift_recurrence")

    def wan_incident_history(
        self, *, fingerprint: str, now: float | None = None
    ) -> DependencySurfaceStatus:
        statuses = dependency_blocked_statuses(now=now)
        return next(s for s in statuses if s.surface == "memory_wan_incident_retrieve")


class NetworkIntelligenceService:
    """Application service for Phase 5 READY network slices."""

    def __init__(
        self,
        *,
        event_store: NetworkEventStorePort | None = None,
        twin: TwinNetworkContextPort | None = None,
        memory: MemoryNetworkRetrievePort | None = None,
        multiwan_mutate: MultiWanMutatePort | None = None,
        full_config_restore: FullConfigRestorePort | None = None,
    ) -> None:
        self._store = event_store
        self._twin = twin or BlockedTwinNetworkContext()
        self._memory = memory or BlockedMemoryNetworkRetrieve()
        self._multiwan = multiwan_mutate
        self._restore = full_config_restore
        self._projected = 0

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> DependencySurfaceStatus:
        """Public twin path-loss surface — no private-member coupling for callers."""
        return self._twin.path_loss_context(wan_path=wan_path, now=now)

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> DependencySurfaceStatus:
        """Public twin cascade surface — delegates to injected TwinNetworkContextPort."""
        return self._twin.cascade_wan_context(origin=origin, now=now)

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
        links: list[NetworkLink] = []
        for row in observations:
            if not isinstance(row, Mapping):
                continue
            if row.get("invented_data") is True:
                # Invent-refuse: skip fabricated rows entirely.
                continue
            identity = row.get("identity") or row.get("device_id") or row.get("id")
            if not identity:
                continue
            status = str(row.get("status") or "unknown").lower()
            evidence = "unavailable" if status in {"unavailable", "missing", "unknown"} else "observed"
            if row.get("enrolled") is True:
                evidence = "enrolled"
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
                try:
                    links.append(
                        NetworkLink(
                            source=str(src),
                            target=str(dst),
                            link_type=str(row.get("link_type") or "unknown"),
                            status=str(row.get("link_status") or "unknown"),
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
        self._project_event(
            type="network.topology_compose",
            source="network_intelligence",
            subject="topology",
            observed_at=stamp,
            evidence_class="unavailable" if status == "unavailable" else "observed",
            payload={
                "status": result.status,
                "site_count": len(result.sites),
                "node_count": len(result.nodes),
                "link_count": len(result.links),
                "missing_sites": list(result.missing_sites),
                "invented_data": False,
                "authority": "none",
            },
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
        if self._multiwan is not None:
            # Hermetic gate: any call proves a safety violation in tests.
            # Production path leaves _multiwan as None and never mutates.
            pass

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
            evidence_class="hermetic" if advisory.invented_data else "observed",
            payload={
                "feature": "JI-06",
                "overwrites_multiwan_v10": False,
                "execution_authorization": False,
                "policy_source": advisory.policy_source,
                "authority": "none",
            },
        )
        return advisory

    def assert_no_multiwan_mutate(self) -> None:
        """Hermetic helper — raise if a mutate probe was invoked."""
        if isinstance(self._multiwan, _CountingMutateProbe) and self._multiwan.calls:
            raise AssertionError("multiwan_v10_mutate_invoked")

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
        if self._restore is not None:
            # Presence of restore port is for hermetic assertion only.
            pass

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
                evidence_class="observed",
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

    def assert_no_full_config_restore(self) -> None:
        if isinstance(self._restore, _CountingRestoreProbe) and self._restore.calls:
            raise AssertionError("full_config_restore_invoked")

    def hidden_problems(
        self,
        *,
        grafana_available: bool | None,
        collector_available: bool | None = None,
        snapshot: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> HiddenProblemSurface:
        """JI-08 — Grafana/collector unavailable → explicit unavailable, not healthy zeros."""
        stamp = time.time() if now is None else float(now)

        if grafana_available is False:
            surface = HiddenProblemSurface(
                status="grafana_unavailable",
                problems=(),
                missing_monitoring_proposals=(),
                grafana_available=False,
                collector_available=collector_available,
                fabricated=False,
                observed_at=stamp,
                reason="grafana_unavailable",
            )
        elif collector_available is False:
            surface = HiddenProblemSurface(
                status="collector_unavailable",
                problems=(),
                missing_monitoring_proposals=(),
                grafana_available=grafana_available,
                collector_available=False,
                fabricated=False,
                observed_at=stamp,
                reason="collector_unavailable",
            )
        elif snapshot is None:
            surface = HiddenProblemSurface(
                status="unavailable",
                problems=(),
                missing_monitoring_proposals=(),
                grafana_available=grafana_available,
                collector_available=collector_available,
                fabricated=False,
                observed_at=stamp,
                reason="snapshot_unavailable",
            )
        else:
            if snapshot.get("fabricated") is True:
                raise ValueError("fabricated_hidden_problems_forbidden")
            problems = tuple(snapshot.get("problems") or ())
            proposals = tuple(snapshot.get("missing_monitoring_proposals") or ())
            status = str(snapshot.get("status") or "ok")
            surface = HiddenProblemSurface(
                status=status,
                problems=problems,  # type: ignore[arg-type]
                missing_monitoring_proposals=proposals,  # type: ignore[arg-type]
                grafana_available=grafana_available,
                collector_available=collector_available,
                fabricated=False,
                observed_at=stamp,
                reason=str(snapshot.get("reason") or ""),
            )

        self._project_event(
            type="hidden.problem_snapshot",
            source="network_intelligence",
            subject="hidden_problems",
            observed_at=stamp,
            evidence_class="unavailable" if surface.status.endswith("unavailable") else "observed",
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
        """Honest BLOCKED markers + live twin/memory port probes."""
        stamp = time.time() if now is None else float(now)
        base = list(dependency_blocked_statuses(now=stamp))
        # Contract tests: ports must agree with DEPENDENCY_BLOCKED_SURFACES.
        twin_path = self._twin.path_loss_context(wan_path="starlink", now=stamp)
        twin_cascade = self._twin.cascade_wan_context(origin="ccr2004", now=stamp)
        mem_drift = self._memory.drift_recurrence(device="ccr2004", property_id="dns", now=stamp)
        mem_wan = self._memory.wan_incident_history(fingerprint="fp-wan", now=stamp)
        probed = {
            twin_path.surface: twin_path,
            twin_cascade.surface: twin_cascade,
            mem_drift.surface: mem_drift,
            mem_wan.surface: mem_wan,
        }
        out: list[DependencySurfaceStatus] = []
        for surface in DEPENDENCY_BLOCKED_SURFACES:
            out.append(probed.get(surface) or next(s for s in base if s.surface == surface))
        return tuple(out)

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
        for raw in events:
            etype = str(raw.get("type") or "")
            if etype not in NETWORK_EVENT_TYPES:
                continue
            event = infrastructure_event(
                type=etype,
                source=str(raw.get("source") or "network_intelligence"),
                subject=str(raw.get("subject") or "network"),
                observed_at=float(raw.get("observed_at") or stamp),
                evidence_class=raw.get("evidence_class") or "hermetic",  # type: ignore[arg-type]
                authority="none",
                payload=dict(raw.get("payload") or {}),
                idempotency_key=raw.get("idempotency_key"),
            )
            result = self._store.append(event)
            if result.get("appended") or result.get("status") in {"appended", "duplicate"}:
                appended += 1
                self._projected += 1

        rebuilt = 0
        for event in self._store.iter_since(sequence=0):
            etype = str(event.get("type") or "")
            if etype in NETWORK_EVENT_TYPES:
                # Authority clamp honesty — never promote.
                if event.get("authority") not in ("none", "admission"):
                    raise RuntimeError("rebuild_authority_unclamped")
                rebuilt += 1

        return {
            "ok": True,
            "appended": appended,
            "rebuilt": rebuilt,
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
    ) -> None:
        if self._store is None:
            return
        if type not in NETWORK_EVENT_TYPES:
            raise ValueError("network_event_type_unsupported")
        event = infrastructure_event(
            type=type,
            source=source,
            subject=subject,
            observed_at=observed_at,
            evidence_class=evidence_class,  # type: ignore[arg-type]
            authority="none",
            payload=dict(payload),
        )
        self._store.append(event)
        self._projected += 1


def attach_hermetic_safety_probes(
    service: NetworkIntelligenceService,
) -> tuple[_CountingMutateProbe, _CountingRestoreProbe]:
    """Wire counting probes for hermetic tests — never used in production wiring."""
    mutate = _CountingMutateProbe(calls=[])
    restore = _CountingRestoreProbe(calls=[])
    service._multiwan = mutate
    service._restore = restore
    return mutate, restore


def network_feature_honesty() -> Mapping[str, str]:
    """Phase 5 honesty matrix fragment for docs/audits."""
    return {
        "wan_policy_brief_ji06": "IMPLEMENTED BUT NOT VERIFIED",
        "config_drift_property_ji07": "IMPLEMENTED BUT NOT VERIFIED",
        "hidden_problems_ji08": "IMPLEMENTED BUT NOT VERIFIED",
        "topology_invent_refuse": "IMPLEMENTED BUT NOT VERIFIED",
        "eda_network_projection": "IMPLEMENTED BUT NOT VERIFIED",
        "authority_fail_closed": "IMPLEMENTED BUT NOT VERIFIED",
        "twin_path_loss_sim": "BLOCKED",
        "twin_cascade_wan_context": "BLOCKED",
        "memory_drift_recurrence": "BLOCKED",
        "memory_wan_incident_retrieve": "BLOCKED",
        "phase5_overall": "PARTIAL",
        "physical_execution": "DISABLED",
        "multiwan_v10_overwrite": "FORBIDDEN",
        "full_config_overwrite": "FORBIDDEN",
        "depends_on_phase3_twin": "PARTIAL (path-loss/cascade only)",
        "depends_on_phase4_memory": "PARTIAL (recurrence retrieve only)",
        "base_branch": "main@b7e39a5d",
    }
