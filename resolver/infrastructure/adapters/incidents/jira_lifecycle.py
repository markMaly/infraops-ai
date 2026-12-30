"""Jira incident lifecycle observe — probe/search only (no create/close/reopen).

Workstream H integrates Jira via existing jira_probe / JiraHistory read paths.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Mapping


class JiraLifecycleObserveAdapter:
    """Read-only Jira posture for incident intelligence surfaces."""

    def __init__(
        self,
        *,
        enrolled_endpoint: str | None = None,
        enrolled_project: str | None = None,
        profile: Mapping[str, Any] | None = None,
        probe_factory: Callable[[str, str], Callable[[Mapping[str, Any]], bool]] | None = None,
    ) -> None:
        self._endpoint = enrolled_endpoint
        self._project = enrolled_project
        self._profile = dict(profile or {})
        self._probe_factory = probe_factory

    def observe(self, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = now if now is not None else time.time()
        if not self._endpoint or not self._project:
            return {
                "ok": False,
                "available": False,
                "status": "unavailable",
                "reason": "jira_enrollment_missing",
                "lifecycle_writes": False,
                "authority": "none",
                "physical_writes": False,
                "observed_at": stamp,
                "invented_data": False,
            }

        factory = self._probe_factory
        if factory is None:
            from resolver.jira_sync import jira_probe

            factory = jira_probe

        try:
            probe = factory(self._endpoint, self._project)
            ok = bool(probe(self._profile)) if self._profile else False
            if not self._profile:
                return {
                    "ok": False,
                    "available": False,
                    "status": "unavailable",
                    "reason": "jira_credentials_missing",
                    "lifecycle_writes": False,
                    "authority": "none",
                    "physical_writes": False,
                    "observed_at": stamp,
                    "invented_data": False,
                }
        except Exception as exc:
            return {
                "ok": False,
                "available": False,
                "status": "unavailable",
                "reason": type(exc).__name__,
                "lifecycle_writes": False,
                "authority": "none",
                "physical_writes": False,
                "observed_at": stamp,
                "invented_data": False,
            }

        return {
            "ok": ok,
            "available": ok,
            "status": "reachable" if ok else "unreachable",
            "reason": "jira_probe_ok" if ok else "jira_probe_failed",
            "project": self._project,
            "lifecycle_writes": False,
            "create_incident": False,
            "close_incident": False,
            "reopen_incident": False,
            "authority": "none",
            "physical_writes": False,
            "observed_at": stamp,
            "invented_data": False,
        }
