"""Unified asset registry — in-memory projection over catalog Asset records.

Does not invent enrollment. Unknown stays unknown. Fail-closed on invalid ids.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping

from resolver.domain.contracts.catalog import Asset, new_asset
from resolver.domain.contracts.twin import (
    TwinAssetState,
    TwinConfidence,
    TwinLink,
    TwinObservation,
    confidence_from_age,
)


@dataclass
class UnifiedAssetRegistry:
    """Single registry for twin assets / links / observations."""

    _assets: dict[str, TwinAssetState] = field(default_factory=dict)
    _links: dict[str, TwinLink] = field(default_factory=dict)
    _observations: list[TwinObservation] = field(default_factory=list)
    _by_adapter: dict[str, str] = field(default_factory=dict)
    _by_name: dict[str, str] = field(default_factory=dict)

    def upsert_asset(self, state: TwinAssetState) -> TwinAssetState:
        # IH-04b: healthy requires observed confidence — refuse bypass of ensure_from_catalog.
        if state.health == "healthy" and state.confidence != "observed":
            raise ValueError("healthy_requires_observed_confidence")
        asset_id = state.asset.id
        previous = self._assets.get(asset_id)
        self._assets[asset_id] = state
        if state.adapter_id:
            self._by_adapter[state.adapter_id] = asset_id
        self._by_name[state.asset.name] = asset_id
        return previous or state

    def get(self, asset_id: str) -> TwinAssetState | None:
        return self._assets.get(asset_id)

    def get_by_adapter(self, adapter_id: str) -> TwinAssetState | None:
        aid = self._by_adapter.get(adapter_id)
        return self._assets.get(aid) if aid else None

    def get_by_name(self, name: str) -> TwinAssetState | None:
        aid = self._by_name.get(name)
        return self._assets.get(aid) if aid else None

    def upsert_link(self, link: TwinLink) -> None:
        if link.source_asset_id not in self._assets or link.target_asset_id not in self._assets:
            # Fail closed: refuse dangling links rather than inventing assets.
            raise ValueError("twin_link_endpoints_missing")
        self._links[link.id] = link

    def record_observation(self, observation: TwinObservation) -> None:
        if observation.asset_id not in self._assets:
            raise ValueError("observation_asset_missing")
        self._observations.append(observation)
        # Cap history in memory; durable history belongs to infrastructure.
        if len(self._observations) > 10_000:
            self._observations = self._observations[-5_000:]

    def assets(self) -> tuple[TwinAssetState, ...]:
        return tuple(sorted(self._assets.values(), key=lambda s: s.asset.id))

    def links(self) -> tuple[TwinLink, ...]:
        return tuple(sorted(self._links.values(), key=lambda l: l.id))

    def observations(self, *, asset_id: str | None = None, limit: int = 200) -> tuple[TwinObservation, ...]:
        rows = self._observations
        if asset_id:
            rows = [o for o in rows if o.asset_id == asset_id]
        return tuple(rows[-max(1, min(limit, 2000)) :])

    def ensure_from_catalog(
        self,
        *,
        kind: str,
        name: str,
        adapter_id: str | None = None,
        site_id: str | None = None,
        health: str = "unknown",
        confidence: TwinConfidence = "unknown",
        observed_at: float | None = None,
        attributes: Mapping[str, object] | None = None,
        now: float | None = None,
    ) -> TwinAssetState:
        """Create or refresh an asset. Never upgrades unknown→healthy without evidence."""
        existing = self.get_by_adapter(adapter_id) if adapter_id else self.get_by_name(name)
        conf = confidence
        if observed_at is None and conf in ("observed", "inferred"):
            # Missing timestamp is incomplete evidence — never keep observed/inferred.
            conf = "unknown"
        elif observed_at is not None:
            conf = confidence_from_age(observed_at, now=now, base=confidence)
        # Never promote unknown/weaker confidence to observed on refresh.
        _rank = {"unknown": 0, "stale": 1, "inferred": 2, "observed": 3}
        if existing is not None and _rank.get(conf, 0) > _rank.get(existing.confidence, 0):
            if conf == "observed" and existing.confidence != "observed":
                conf = existing.confidence
        allowed_health = ("healthy", "degraded", "unhealthy", "unknown", "stale")
        requested_health = health if health in allowed_health else "unknown"
        # IH-04: healthy is allowed only with age-adjusted observed confidence.
        if requested_health == "healthy" and conf != "observed":
            requested_health = "stale" if conf == "stale" else "unknown"
        if existing is None:
            asset = new_asset(kind=kind, name=name, site_id=site_id)
            state = TwinAssetState(
                asset=asset,
                adapter_id=adapter_id,
                health=requested_health,  # type: ignore[arg-type]
                confidence=conf,
                last_observed_at=observed_at,
                attributes=dict(attributes or {}),
            )
            self.upsert_asset(state)
            return state
        # Refresh without inventing healthier status when confidence drops.
        new_health = existing.health
        if conf in ("stale", "unknown") and existing.health == "healthy":
            new_health = "stale" if conf == "stale" else "unknown"
        elif requested_health in ("healthy", "degraded", "unhealthy") and conf == "observed":
            new_health = requested_health  # type: ignore[assignment]
        elif requested_health in ("degraded", "unhealthy") and conf in ("observed", "inferred"):
            new_health = requested_health  # type: ignore[assignment]
        if new_health == "healthy" and conf != "observed":
            new_health = "stale" if conf == "stale" else "unknown"
        merged_attrs = dict(existing.attributes)
        merged_attrs.update(dict(attributes or {}))
        state = TwinAssetState(
            asset=existing.asset,
            adapter_id=adapter_id or existing.adapter_id,
            health=new_health,  # type: ignore[arg-type]
            confidence=conf,
            last_observed_at=observed_at if observed_at is not None else existing.last_observed_at,
            plane_roles=existing.plane_roles,
            config_fingerprint=existing.config_fingerprint,
            drift_detected=existing.drift_detected,
            attributes=merged_attrs,
        )
        self.upsert_asset(state)
        return state

    def replace_all(
        self,
        assets: Iterable[TwinAssetState],
        links: Iterable[TwinLink],
    ) -> None:
        self._assets.clear()
        self._links.clear()
        self._by_adapter.clear()
        self._by_name.clear()
        for state in assets:
            self.upsert_asset(state)
        for link in links:
            self.upsert_link(link)
