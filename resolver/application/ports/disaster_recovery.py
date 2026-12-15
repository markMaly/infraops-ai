"""Application ports for Phase 7 DR/HA — infrastructure implements these."""
from __future__ import annotations

from typing import Protocol, Sequence

from resolver.domain.contracts.disaster_recovery import (
    BackupArtifact,
    DrRunbookBinding,
    FailoverPlan,
    HaHealthProjection,
    RestoreRehearsalReport,
    SiteAgentPosture,
)


class BackupLedgerPort(Protocol):
    def record_backup(self, artifact: BackupArtifact) -> BackupArtifact: ...

    def get_backup(self, artifact_id: str) -> BackupArtifact | None: ...

    def list_backups(self, *, limit: int = 50) -> Sequence[BackupArtifact]: ...


class RestoreRehearsalPort(Protocol):
    def record_rehearsal(self, report: RestoreRehearsalReport) -> RestoreRehearsalReport: ...

    def list_rehearsals(self, *, limit: int = 50) -> Sequence[RestoreRehearsalReport]: ...


class FailoverPlanPort(Protocol):
    def record_plan(self, plan: FailoverPlan) -> FailoverPlan: ...

    def get_plan(self, plan_id: str) -> FailoverPlan | None: ...


class HaHealthPort(Protocol):
    def record_projection(self, projection: HaHealthProjection) -> HaHealthProjection: ...

    def latest_projection(self) -> HaHealthProjection | None: ...


class RunbookBindPort(Protocol):
    def record_binding(self, binding: DrRunbookBinding) -> DrRunbookBinding: ...

    def get_binding(self, runbook_id: str) -> DrRunbookBinding | None: ...


class SiteAgentPosturePort(Protocol):
    def record_posture(self, posture: SiteAgentPosture) -> SiteAgentPosture: ...

    def get_posture(self, agent_id: str) -> SiteAgentPosture | None: ...


class DisasterRecoveryStorePort(
    BackupLedgerPort,
    RestoreRehearsalPort,
    FailoverPlanPort,
    HaHealthPort,
    RunbookBindPort,
    SiteAgentPosturePort,
    Protocol,
):
    """Aggregate port for hermetic Phase 7 DR/HA persistence."""

    def ensure_schema(self) -> None: ...
