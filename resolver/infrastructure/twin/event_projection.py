"""Event-store twin source — paged iter_since rebuild (P2-C/G invariants)."""
from __future__ import annotations

from typing import Any, Iterator, Mapping, Sequence

from resolver.domain.contracts.events import infrastructure_event


class EventStoreTwinSource:
    """Wraps SqliteEventStore / EventStorePort for twin rebuild."""

    def __init__(self, store: Any) -> None:
        self._store = store

    def append_advisory(self, event: Mapping[str, Any]) -> Mapping[str, Any] | None:
        """Append an advisory twin event. Never upgrades authority above none."""
        if not hasattr(self._store, "append"):
            return None
        payload = dict(event)
        if str(payload.get("authority") or "none") != "none":
            payload["authority"] = "none"
        return self._store.append(payload)

    def publish_topology_changes(
        self, changes: Sequence[Mapping[str, Any]], *, now: float | None = None
    ) -> int:
        """Project topology change events onto the shared EDA bus (advisory only)."""
        published = 0
        for change in changes:
            if not isinstance(change, Mapping):
                continue
            subject = str(change.get("asset_id") or change.get("subject") or "twin")
            conf = str(change.get("confidence") or "unknown")
            evidence = conf if conf in ("observed", "inferred", "stale", "unknown") else "unknown"
            event = infrastructure_event(
                type="twin.topology_change",
                source="digital_twin",
                subject=subject,
                observed_at=(
                    float(change["observed_at"])
                    if change.get("observed_at") is not None
                    else None
                ),
                evidence_class=evidence,  # type: ignore[arg-type]
                authority="none",
                payload={
                    "change_type": change.get("change_type"),
                    "change_id": change.get("id"),
                    "before": dict(change.get("before") or {}),
                    "after": dict(change.get("after") or {}),
                    "physical_writes": False,
                    "authority": "none",
                    "source_observed_at": change.get("observed_at"),
                    "confidence": evidence,
                },
            )
            if self.append_advisory(event) is not None:
                published += 1
        return published

    def high_water(self) -> int:
        if hasattr(self._store, "high_water_mark"):
            return int(self._store.high_water_mark())
        if hasattr(self._store, "high_water"):
            return int(self._store.high_water())
        # Fallback: scan
        last = 0
        for event in self.iter_since(0, batch_size=1000):
            seq = event.get("sequence")
            if isinstance(seq, int):
                last = max(last, seq)
        return last

    def iter_since(self, sequence: int = 0, *, batch_size: int = 500) -> Iterator[Mapping[str, Any]]:
        batch = max(1, min(int(batch_size), 1000))
        cursor = int(sequence)
        while True:
            # SqliteEventStore.iter_since is keyword-only for sequence.
            try:
                page = list(self._store.iter_since(sequence=cursor, batch_size=batch))
            except TypeError:
                page = list(self._store.iter_since(cursor, batch_size=batch))
            if not page:
                break
            for event in page:
                if isinstance(event, Mapping):
                    yield dict(event)
                    seq = event.get("sequence")
                    if isinstance(seq, int):
                        cursor = max(cursor, seq)
            if len(page) < batch:
                break
            # Advance past last sequence to avoid re-reading the same page.
            last = page[-1]
            seq = last.get("sequence") if isinstance(last, Mapping) else None
            if not isinstance(seq, int):
                break
            cursor = seq
