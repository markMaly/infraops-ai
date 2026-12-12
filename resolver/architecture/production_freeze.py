"""Production freeze enforcement (XXXVI.6 / XXXVI.10).

Freeze cannot be lifted by alternative execution paths in this package.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProductionFreezeSnapshot:
    merge_to_main: bool
    nuc_deploy: bool
    physical_device_writes: bool
    production_registries_filled: bool
    synthetic_evidence_as_production: bool
    new_recovery_engine: bool
    freeze_intact: bool
    blockers: tuple[str, ...]


def production_freeze_snapshot() -> ProductionFreezeSnapshot:
    from ..multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
    from ..rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

    registries_filled = bool(PRODUCTION_ROLLBACK_ADAPTERS) or bool(PRODUCTION_MULTI_STEP_PLANS)
    blockers = []
    # Freeze policy: all of these remain blocked.
    merge = False
    nuc = False
    physical = False
    synthetic = False
    new_engine = False
    if registries_filled:
        blockers.append("production_registries_must_stay_empty")
    intact = (
        merge is False
        and nuc is False
        and physical is False
        and registries_filled is False
        and synthetic is False
        and new_engine is False
    )
    return ProductionFreezeSnapshot(
        merge_to_main=merge,
        nuc_deploy=nuc,
        physical_device_writes=physical,
        production_registries_filled=registries_filled,
        synthetic_evidence_as_production=synthetic,
        new_recovery_engine=new_engine,
        freeze_intact=intact,
        blockers=tuple(blockers),
    )


def assert_freeze_intact() -> ProductionFreezeSnapshot:
    snap = production_freeze_snapshot()
    if not snap.freeze_intact:
        raise RuntimeError("production_freeze_violated:" + ",".join(snap.blockers))
    return snap
