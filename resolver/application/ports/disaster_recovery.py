"""Application ports for Phase 7 DR/HA — infrastructure implements these."""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.disaster_recovery import (
    BackupArtifact,
    DrRunbookBinding,
    FailoverPlan,
    HaHealthProjection,
    RestoreRehearsalReport,
    SiteAgentPosture,
)
from resolver.domain.contracts.event_bus import EventBusPort
from resolver.domain.contracts.events import InfrastructureEvent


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


class DrTransactionalOutboxPort(Protocol):
    """Durable transactional outbox — not a second event bus.

    State mutations and outbox rows commit in one SQLite transaction. Pending
    rows may later publish onto the sole EDA ``EventBusPort``.
    """

    def record_backup_with_outbox(
        self,
        artifact: BackupArtifact,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> BackupArtifact: ...

    def record_rehearsal_with_outbox(
        self,
        report: RestoreRehearsalReport,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> RestoreRehearsalReport: ...

    def record_plan_with_outbox(
        self,
        plan: FailoverPlan,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> FailoverPlan: ...

    def record_projection_with_outbox(
        self,
        projection: HaHealthProjection,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> HaHealthProjection: ...

    def record_binding_with_outbox(
        self,
        binding: DrRunbookBinding,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> DrRunbookBinding: ...

    def record_posture_with_outbox(
        self,
        posture: SiteAgentPosture,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> SiteAgentPosture: ...

    def enqueue_outbox_only(
        self,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_before_commit: bool = False,
    ) -> Sequence[InfrastructureEvent]: ...

    def list_pending_outbox(self, *, limit: int = 100) -> Sequence[InfrastructureEvent]: ...

    def outbox_status_counts(self) -> Mapping[str, int]: ...

    def mark_outbox_published(
        self,
        event_ids: Sequence[str],
        *,
        fencing_tokens: Mapping[str, int],
    ) -> int: ...

    def publish_pending_to_bus(
        self, bus: EventBusPort, *, max_batch: int = 100
    ) -> Mapping[str, Any]: ...


class DisasterRecoveryStorePort(
    BackupLedgerPort,
    RestoreRehearsalPort,
    FailoverPlanPort,
    HaHealthPort,
    RunbookBindPort,
    SiteAgentPosturePort,
    DrTransactionalOutboxPort,
    Protocol,
):
    """Aggregate port for hermetic Phase 7 DR/HA persistence + outbox."""

    def ensure_schema(self) -> None: ...
