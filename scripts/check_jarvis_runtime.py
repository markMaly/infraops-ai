"""Non-deploying image probe. Uses only temporary stores, never production configuration."""
from __future__ import annotations

import json
from tempfile import TemporaryDirectory

from resolver.bootstrap.wiring import bootstrap_application


def check():
    with TemporaryDirectory(prefix="jarvis-package-") as root:
        settings = {
            "INFRAOPS_DEPLOYMENT": "test",
            "INFRAOPS_OPERATING_MODE": "shadow",
            "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
            "INFRAOPS_JARVIS_READ_ONLY": "1",
            "INFRAOPS_EVENT_BUS_DB": root + "/events.db",
            "INFRAOPS_TWIN_MEMORY_DB": root + "/memory.db",
            "INFRAOPS_DEPENDENCIES": '{"technitium_dns":["mikrotik_ccr2004"]}',
        }
        initial = bootstrap_application(environ=settings)
        initial.advisory.twin.predictive.intelligence.remember_incident(
            incident_id="jarvis-package-probe", fingerprint="package-check",
            status="open", evidence_ids=("isolated-check",),
        )
        reopened = bootstrap_application(environ=settings)
        summary = reopened.advisory.summary()
        history = reopened.network.historical_wan_incidents(fingerprint="package-check")
        loss = reopened.network.path_loss_context(wan_path="mikrotik_ccr2004")
        child = reopened.advisory.twin.registry.get_by_adapter("technitium_dns")
        if not all((
            summary["ok"] is True, summary["production_go"] is False,
            reopened.authorize_mutation is False, reopened.production_registries_empty,
            reopened.event_bus is not None, reopened.phase9_smarthome is not None,
            reopened.phase9_incidents is not None, history.invented_data is False,
            len(history.incidents) == 1, child.asset.id in loss.affected_asset_ids,
            loss.simulation_only is True, loss.physical_writes is False,
            loss.confidence == "inferred", loss.execution_authorization is False,
        )):
            raise RuntimeError("jarvis_package_integration_failed")
        row = history.incidents[0]
        if row.get("incident_id") != "jarvis-package-probe" or list(row.get("evidence_ids", ())) != ["isolated-check"]:
            raise RuntimeError("jarvis_memory_readback_failed")
        return {"scope": "isolated_package", "memory_readback": True,
                "enrolled_dependency_simulated": True, "production_go": False}


if __name__ == "__main__":
    print(json.dumps(check(), sort_keys=True))
