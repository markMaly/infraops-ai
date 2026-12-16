"""Phase 9 / Workstream H — wire real RO adapters into observe + incident intelligence.

Never enables actuation. Missing DB/enrollment → honest unavailable via adapters.
"""
from __future__ import annotations

from typing import Any, Mapping

from resolver.application.use_cases.phase9_incident_intelligence import (
    Phase9IncidentIntelligence,
)
from resolver.application.use_cases.phase9_smarthome_observe import Phase9SmartHomeObserve
from resolver.infrastructure.adapters.incidents.cases_feed import ResolverCasesIncidentFeed
from resolver.infrastructure.adapters.incidents.grafana_probe import (
    GrafanaIntegrationProbeAdapter,
)
from resolver.infrastructure.adapters.incidents.jira_lifecycle import (
    JiraLifecycleObserveAdapter,
)
from resolver.infrastructure.adapters.smarthome.fibaro_observe import (
    FibaroHealthObserveAdapter,
)
from resolver.infrastructure.adapters.smarthome.zyxel_network_observe import (
    ZyxelNetworkObserveAdapter,
)


def build_phase9_smarthome_observe(
    *,
    database: str | None = None,
    publisher: Any | None = None,
    integrations: list[Mapping[str, Any]] | None = None,
    twin: Mapping[str, Any] | None = None,
) -> Phase9SmartHomeObserve:
    devices = FibaroHealthObserveAdapter(database)
    network = ZyxelNetworkObserveAdapter(database)
    return Phase9SmartHomeObserve(
        devices,
        network,
        publisher=publisher,
        integrations=integrations,
        twin=twin,
        fibaro_diagnostics=getattr(devices, "fibaro_resource_diagnostics", None),
    )


def build_phase9_incident_intelligence(
    *,
    database: str | None = None,
    inbox: str | None = None,
    grafana_probe: Any | None = None,
    jira_endpoint: str | None = None,
    jira_project: str | None = None,
    jira_profile: Mapping[str, Any] | None = None,
    publisher: Any | None = None,
) -> Phase9IncidentIntelligence:
    feed = ResolverCasesIncidentFeed(database)
    grafana = GrafanaIntegrationProbeAdapter(
        database=database,
        inbox=inbox,
        probe=grafana_probe,
    )
    jira = JiraLifecycleObserveAdapter(
        enrolled_endpoint=jira_endpoint,
        enrolled_project=jira_project,
        profile=jira_profile,
    )
    return Phase9IncidentIntelligence(
        feed,
        grafana,
        publisher=publisher,
        jira_observe=jira,
    )
