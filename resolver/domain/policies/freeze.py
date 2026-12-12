"""Authoritative production freeze policy (domain-level; no env loading)."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class SafetyState(str, Enum):
    BLOCKED = "blocked"
    ALLOWED = "allowed"
    UNKNOWN = "unknown"
    VERIFIED = "verified"


@dataclass(frozen=True)
class FreezePolicy:
    """Canonical allow-flags. Defaults are fail-closed (all False)."""

    allow_merge_to_main: bool = False
    allow_nuc_deploy: bool = False
    allow_physical_writes: bool = False
    allow_production_registry_fill: bool = False
    allow_synthetic_as_production: bool = False
    allow_new_recovery_engine: bool = False

    def intact(self) -> bool:
        return not any(
            (
                self.allow_merge_to_main,
                self.allow_nuc_deploy,
                self.allow_physical_writes,
                self.allow_production_registry_fill,
                self.allow_synthetic_as_production,
                self.allow_new_recovery_engine,
            )
        )


def default_freeze_policy() -> FreezePolicy:
    return FreezePolicy()
