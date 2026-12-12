"""Startup configuration validation (XXXVI.6)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


_SECRET_SUFFIXES = ("_SECRET", "_TOKEN", "_PASSWORD", "_KEY", "_CREDENTIAL")
_FORBIDDEN_IN_ARGV_ENV = frozenset(
    {
        "INFRAOPS_CREDENTIAL_KEY",
        "INFRAOPS_INTEGRATION_ADMIN_TOKEN",
    }
)


@dataclass
class StartupConfigReport:
    ok: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    redacted_secret_keys: list[str] = field(default_factory=list)
    deployment: str | None = None
    phase: int = 36


def _is_secret_key(key: str) -> bool:
    upper = key.upper()
    return any(upper.endswith(suffix) for suffix in _SECRET_SUFFIXES) or upper in _FORBIDDEN_IN_ARGV_ENV


def validate_startup_configuration(environ: dict[str, str] | None = None) -> StartupConfigReport:
    env = environ if environ is not None else dict(os.environ)
    report = StartupConfigReport(ok=True, deployment=env.get("INFRAOPS_DEPLOYMENT"))
    # Deployment marker required for non-dev clarity.
    if not report.deployment:
        report.warnings.append("INFRAOPS_DEPLOYMENT_unset")
    # Secrets must not appear as empty placeholders that look configured.
    for key, value in env.items():
        if not _is_secret_key(key):
            continue
        report.redacted_secret_keys.append(key)
        if value is None:
            continue
        if isinstance(value, str) and value.strip() in ("changeme", "password", "secret", "TODO"):
            report.ok = False
            report.errors.append(f"insecure_placeholder:{key}")
    # Freeze-related: production registries filled via env injection is invalid.
    if env.get("INFRAOPS_ALLOW_PRODUCTION_REGISTRY_FILL") == "1":
        report.ok = False
        report.errors.append("production_registry_fill_forbidden")
    # Physical write arming must stay off under freeze.
    if env.get("INFRAOPS_ALLOW_PHYSICAL_WRITES") == "1":
        report.ok = False
        report.errors.append("physical_writes_forbidden_under_freeze")
    report.redacted_secret_keys = sorted(set(report.redacted_secret_keys))
    return report
