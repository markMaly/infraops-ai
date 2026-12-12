"""Explicit dependency wiring (no automatic production mutation enrollment)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from resolver.architecture.config_startup import StartupConfigReport, validate_startup_configuration
from resolver.architecture.device_catalog import catalog_snapshot
from resolver.architecture.production_freeze import (
    ProductionFreezeSnapshot,
    assert_freeze_intact,
    mutations_admitted,
)
from resolver.architecture.remediation_lifecycle import lifecycle_snapshot
from resolver.domain.policies import default_freeze_policy
from resolver.infrastructure.persistence.recovery_gateway import SqliteReservationGateway
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


@dataclass(frozen=True)
class ApplicationContainer:
    """Typed composition root for hermetic application services."""

    config: StartupConfigReport
    freeze: ProductionFreezeSnapshot
    lifecycle: dict[str, Any]
    devices: dict[str, Any]
    reservation_gateway: SqliteReservationGateway
    authorize_mutation: bool
    production_registries_empty: bool

    @property
    def ok(self) -> bool:
        return (
            self.config.ok
            and self.freeze.freeze_intact
            and self.production_registries_empty
            and not self.authorize_mutation
        )


def bootstrap_application(*, environ: Mapping[str, str] | None = None) -> ApplicationContainer:
    """Validate config + freeze before constructing services; fail closed on errors."""
    config = validate_startup_configuration(dict(environ) if environ is not None else None)
    if not config.ok:
        raise RuntimeError("invalid_startup_configuration:" + ",".join(config.errors))
    freeze = assert_freeze_intact(environ=environ)
    policy = default_freeze_policy()
    if not policy.intact():
        raise RuntimeError("domain_freeze_policy_compromised")
    if not mutations_admitted(environ=environ):
        # Expected under freeze — services may still be constructed read-only.
        pass
    registries_empty = PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}
    if not registries_empty:
        raise RuntimeError("production_registries_must_stay_empty")
    return ApplicationContainer(
        config=config,
        freeze=freeze,
        lifecycle=lifecycle_snapshot(),
        devices=catalog_snapshot(),
        reservation_gateway=SqliteReservationGateway(),
        authorize_mutation=False,
        production_registries_empty=registries_empty,
    )
