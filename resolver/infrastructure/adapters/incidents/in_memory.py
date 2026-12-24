"""In-memory incident feed + Grafana probe doubles — hermetic only."""
from __future__ import annotations

from typing import Any, Mapping, MutableSequence, Sequence


class InMemoryIncidentFeed:
    """Test double implementing IncidentFeedPort."""

    def __init__(self, incidents: Sequence[Mapping[str, Any]] | None = None) -> None:
        self._incidents: MutableSequence[dict[str, Any]] = [
            dict(row) for row in (incidents or ())
        ]

    def add(self, incident: Mapping[str, Any]) -> None:
        self._incidents.append(dict(incident))

    def list_open_incidents(self, *, now: float | None = None) -> Sequence[Mapping[str, Any]]:
        return [
            row
            for row in self._incidents
            if row.get("state") not in ("resolved", "test", "closed")
        ]


class InMemoryGrafanaProbe:
    """Test double implementing GrafanaProbePort."""

    def __init__(self, result: Mapping[str, Any] | None = None) -> None:
        self._result: dict[str, Any] = dict(
            result
            or {
                "available": True,
                "ok": True,
                "probe_ok": True,
                "auth_ok": True,
                "reachable": True,
            }
        )

    def set_down(self, *, reason: str = "grafana_unreachable") -> None:
        self._result = {
            "available": False,
            "ok": False,
            "probe_ok": False,
            "auth_ok": None,
            "reachable": False,
            "status": "down",
            "reason": reason,
        }

    def set_available(self) -> None:
        self._result = {
            "available": True,
            "ok": True,
            "probe_ok": True,
            "auth_ok": True,
            "reachable": True,
            "status": "up",
            "reason": "grafana_reachable",
        }

    def probe(self, *, now: float | None = None) -> Mapping[str, Any]:
        return dict(self._result)
