"""Explicit dependency wiring (no automatic production mutation enrollment)."""
from __future__ import annotations

from resolver.architecture.config_startup import validate_startup_configuration
from resolver.architecture.device_catalog import catalog_snapshot
from resolver.architecture.production_freeze import assert_freeze_intact
from resolver.architecture.remediation_lifecycle import lifecycle_snapshot
from resolver.domain.policies import default_freeze_policy
from resolver.infrastructure.persistence.recovery_gateway import SqliteReservationGateway


def bootstrap_application(*, environ: dict[str, str] | None = None) -> dict:
    """Validate config + freeze, return explicitly wired capabilities."""
    config = validate_startup_configuration(environ)
    freeze = assert_freeze_intact()
    policy = default_freeze_policy()
    if not policy.intact():
        raise RuntimeError("domain_freeze_policy_compromised")
    return {
        "ok": config.ok and freeze.freeze_intact,
        "config": config,
        "freeze": freeze,
        "lifecycle": lifecycle_snapshot(),
        "devices": catalog_snapshot(),
        "reservation_gateway": SqliteReservationGateway(),
        "authorize_mutation": False,
        "production_registries_empty": True,
    }
