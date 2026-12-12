#!/usr/bin/env python3
"""Read-only shadow-mode acceptance for configured production integrations.

Forces mutations=false. Never enrolls remediation adapters. Never fills PRODUCTION_*.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


SHADOW_CHECKS = (
    "metrics_collection",
    "alert_ingestion",
    "incident_correlation",
    "diagnosis",
    "remediation_plan_generation",
    "independent_verification",
    "incident_memory",
    "jira_connectivity",
)


def load_config(path: Path) -> dict:
    cfg = json.loads(path.read_text(encoding="utf-8"))
    if cfg.get("schema") != 1:
        raise ValueError("production_config_schema")
    if cfg.get("operating_mode") not in ("shadow", None):
        # Allow with_rollback configs to be *assessed* in shadow, but report hold.
        pass
    return cfg


def assess_integration(device_id: str, row: dict) -> dict:
    configured = True
    missing = []
    for key, value in row.items():
        if isinstance(value, str) and value.startswith("MISSING"):
            configured = False
            missing.append(key)
    remediation = row.get("remediation", "UNKNOWN")
    return {
        "device_id": device_id,
        "configured": configured,
        "missing_fields": missing,
        "capability_target": row.get("capability_target"),
        "remediation_policy": remediation,
        "shadow_mutations_allowed": False,
        "acceptance": "READY_FOR_SHADOW_PROBE" if configured else "BLOCKED_MISSING_CONFIGURATION",
    }


def run_shadow_acceptance(*, config_path: Path, allow_network: bool) -> dict:
    cfg = load_config(config_path)
    integrations = cfg.get("integrations") or {}
    devices = [assess_integration(k, v) for k, v in integrations.items() if isinstance(v, dict)]

    # Catalog alignment (observational).
    try:
        from resolver.architecture.device_catalog import catalog_snapshot
        from resolver.operating_modes import resolve_operating_mode
    except ImportError:
        catalog_snapshot = None
        resolve_operating_mode = None

    mode = resolve_operating_mode(mode="shadow") if resolve_operating_mode else {
        "name": "Monitoring Only",
        "mutations": False,
        "activation": "shadow",
    }
    if mode.get("mutations") is not False:
        raise RuntimeError("shadow_mode_must_disable_mutations")

    pipeline = {name: {"status": "PREPARED", "mutations": False} for name in SHADOW_CHECKS}
    if not allow_network:
        for name in pipeline:
            pipeline[name]["status"] = "SKIPPED_NO_NETWORK"
            pipeline[name]["detail"] = "Pass --allow-network on an authorized host to probe live endpoints"
    else:
        # Live probes are host-specific; do not invent success. Mark as requiring operator evidence.
        for name in pipeline:
            pipeline[name]["status"] = "REQUIRES_LIVE_EVIDENCE"
            pipeline[name]["detail"] = "Execute on NUC with filled EnvironmentFile; record evidence outside this freeze"

    catalog = catalog_snapshot() if catalog_snapshot else {"devices": []}

    return {
        "decision": "SHADOW_READY_SOFTWARE" if any(d["configured"] for d in devices) else "SHADOW_BLOCKED_CONFIGURATION",
        "operating_mode": mode,
        "mutations_enforced": False,
        "production_registries_empty_required": True,
        "integrations": devices,
        "pipeline": pipeline,
        "catalog_counts": catalog.get("production_adapter_states") or catalog.get("counts"),
        "dns_policy": cfg.get("dns_policy"),
        "wan_policy": cfg.get("wan_policy"),
        "freeze": "active — no remediation activation from this script",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--production-config",
        type=Path,
        default=ROOT / "deploy" / "production.config.example.json",
    )
    parser.add_argument(
        "--allow-network",
        action="store_true",
        help="Mark live probe slots; does not invent connectivity results",
    )
    args = parser.parse_args(argv)
    report = run_shadow_acceptance(config_path=args.production_config, allow_network=args.allow_network)
    print(json.dumps(report, indent=2))
    return 0 if report["decision"].startswith("SHADOW_READY") else 1


if __name__ == "__main__":
    sys.exit(main())
