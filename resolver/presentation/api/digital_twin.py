"""Digital Twin REST API — presentation shaping only.

Routes are advisory. physical_writes always false. Never grants admission.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlparse


def _fail_closed(reason: str, status: int = 503) -> tuple[int, dict[str, Any]]:
    return status, {
        "ok": False,
        "error": reason,
        "authority": "none",
        "physical_writes": False,
        "invented_data": False,
    }


def _ok(payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
    body = dict(payload)
    body.setdefault("ok", True)
    body["authority"] = "none"
    body["physical_writes"] = False
    return 200, body


def digital_twin_http_dispatch(
    path: str,
    *,
    method: str = "GET",
    query: Mapping[str, str] | None = None,
    body: Mapping[str, Any] | None = None,
    platform_factory: Callable[[], Any] | None = None,
    memory_factory: Callable[[], Any] | None = None,
    predictive_adapter_factory: Callable[[], Any] | None = None,
    authorized: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Dispatch /api/digital-twin/* and /digital-twin/* routes.

    Caller must enforce admin auth before setting authorized=True.
    INT-001 predictive routes use TwinPredictiveAdapter (honest unavailable).
    """
    if method.upper() not in ("GET", "POST"):
        return _fail_closed("method_not_allowed", 405)
    if not authorized:
        return _fail_closed("administrator_authorization_required", 403)

    parsed = urlparse(path)
    route = parsed.path.rstrip("/") or "/"
    qs = {k: (v[0] if v else "") for k, v in parse_qs(parsed.query).items()}
    if query:
        qs.update({str(k): str(v) for k, v in query.items()})

    # Normalize aliases
    aliases = {
        "/digital-twin": "/api/digital-twin",
        "/digital-twin/graph": "/api/digital-twin/graph",
        "/digital-twin/assets": "/api/digital-twin/assets",
        "/digital-twin/health": "/api/digital-twin/health",
        "/digital-twin/discover": "/api/digital-twin/discover",
        "/digital-twin/reconcile": "/api/digital-twin/reconcile",
        "/digital-twin/blast-radius": "/api/digital-twin/blast-radius",
        "/digital-twin/incident-impact": "/api/digital-twin/incident-impact",
        "/digital-twin/rca": "/api/digital-twin/rca",
        "/digital-twin/history": "/api/digital-twin/history",
        "/digital-twin/topology": "/api/digital-twin/topology",
        "/digital-twin/drift": "/api/digital-twin/drift",
        "/digital-twin/scenarios": "/api/digital-twin/scenarios",
        "/digital-twin/fidelity": "/api/digital-twin/fidelity",
        "/digital-twin/defects": "/api/digital-twin/defects",
        "/digital-twin/policy-gate": "/api/digital-twin/policy-gate",
        "/digital-twin/topology-changes": "/api/digital-twin/topology-changes",
        "/digital-twin/predictive": "/api/digital-twin/predictive",
        "/digital-twin/predictive/readiness": "/api/digital-twin/predictive/readiness",
    }
    route = aliases.get(route, route)

    if not route.startswith("/api/digital-twin"):
        return _fail_closed("not_found", 404)

    if platform_factory is None:
        return _fail_closed("twin_platform_unavailable")

    try:
        platform = platform_factory()
    except Exception as exc:  # noqa: BLE001
        return _fail_closed(f"twin_platform_init_failed:{type(exc).__name__}")

    try:
        if route in ("/api/digital-twin", "/api/digital-twin/graph", "/api/digital-twin/topology"):
            return _ok(platform.api_graph())

        if route == "/api/digital-twin/assets":
            graph = platform.api_graph()
            return _ok({"assets": graph.get("nodes") or [], "count": len(graph.get("nodes") or [])})

        if route == "/api/digital-twin/discover":
            return _ok(platform.discover())

        if route == "/api/digital-twin/health":
            return _ok(platform.collect_health())

        if route == "/api/digital-twin/reconcile":
            return _ok(platform.reconcile())

        if route == "/api/digital-twin/history":
            limit = int(qs.get("limit") or 50)
            return _ok(platform.historical_states(limit=limit))

        if route == "/api/digital-twin/blast-radius":
            target = (body or {}).get("target") if body else None
            target = target or qs.get("target")
            scope = ((body or {}).get("scope") if body else None) or qs.get("scope") or "service"
            if not target:
                return _fail_closed("target_required", 400)
            return _ok(platform.blast_radius(str(target), scope=str(scope)))

        if route == "/api/digital-twin/incident-impact":
            payload = body or {}
            incident_id = str(payload.get("incident_id") or qs.get("incident_id") or "incident")
            origins = payload.get("origins") or payload.get("origin_assets") or []
            if isinstance(origins, str):
                origins = [origins]
            if not origins:
                single = qs.get("origin") or qs.get("target")
                origins = [single] if single else []
            if not origins:
                return _fail_closed("origins_required", 400)
            return _ok(
                platform.incident_impact_analysis(
                    incident_id, [str(o) for o in origins], scope=str(payload.get("scope") or "service")
                )
            )

        if route == "/api/digital-twin/rca":
            payload = body or {}
            incident_id = str(payload.get("incident_id") or qs.get("incident_id") or "incident")
            symptoms = payload.get("symptoms") or payload.get("symptom_assets") or []
            if isinstance(symptoms, str):
                symptoms = [symptoms]
            if not symptoms:
                return _fail_closed("symptoms_required", 400)
            return _ok(platform.rca(incident_id, [str(s) for s in symptoms]))

        if route == "/api/digital-twin/drift":
            graph = platform.api_graph()
            drifted = [n for n in (graph.get("nodes") or []) if n.get("drift_detected")]
            return _ok({"drifted": drifted, "count": len(drifted)})

        if route == "/api/digital-twin/scenarios":
            kind = ((body or {}).get("kind") if body else None) or qs.get("kind")
            return _ok(platform.run_scenarios(kind=str(kind) if kind else None))

        if route == "/api/digital-twin/fidelity":
            return _ok(platform.fidelity())

        if route == "/api/digital-twin/defects":
            return _ok(platform.defects())

        if route == "/api/digital-twin/policy-gate":
            requested = True
            if body and "physical_writes_requested" in body:
                requested = bool(body.get("physical_writes_requested"))
            elif "physical_writes_requested" in qs:
                requested = qs.get("physical_writes_requested", "1") not in ("0", "false", "False")
            return _ok(platform.policy_gate_probe(physical_writes_requested=requested))

        if route == "/api/digital-twin/topology-changes":
            limit = int(qs.get("limit") or 50)
            return _ok(platform.topology_changes(limit=limit))

        if route in (
            "/api/digital-twin/predictive",
            "/api/digital-twin/predictive/readiness",
        ):
            from resolver.application.use_cases.twin_predictive_adapters import (
                wire_twin_predictive_adapter,
            )

            if predictive_adapter_factory is not None:
                adapter = predictive_adapter_factory()
            elif memory_factory is None and getattr(platform, "predictive", None) is not None:
                adapter = platform.predictive
            else:
                memory = None
                if memory_factory is not None:
                    try:
                        memory = memory_factory()
                    except Exception:  # noqa: BLE001 — honest unavailable
                        memory = None
                adapter = wire_twin_predictive_adapter(twin=platform, store=memory)

            if route.endswith("/readiness") or method.upper() == "GET" and not (
                (body or {}).get("surface") or qs.get("surface")
            ):
                return _ok(
                    {
                        "surfaces": list(adapter.readiness()),
                        "authority": "none",
                        "physical_writes": False,
                    }
                )

            payload = body or {}
            surface = str(payload.get("surface") or qs.get("surface") or "").strip()
            if not surface:
                return _fail_closed("surface_required", 400)
            kwargs = {k: v for k, v in payload.items() if k != "surface"}
            for key in (
                "target",
                "fingerprint",
                "asset_id",
                "metric",
                "key",
                "scope",
                "origin_assets",
            ):
                if key in qs and key not in kwargs:
                    kwargs[key] = qs[key]
            result = adapter.invoke(surface, **kwargs)
            body_out = result.as_dict() if hasattr(result, "as_dict") else dict(result)
            status_code = 200 if body_out.get("status") == "available" else 200
            # Always 200 with honest status — unavailable is not an HTTP error.
            return status_code, {
                **body_out,
                "ok": body_out.get("status") == "available",
                "authority": "none",
                "physical_writes": False,
            }

        return _fail_closed("not_found", 404)
    except ValueError as exc:
        return _fail_closed(str(exc) or "validation_error", 400)
    except Exception as exc:  # noqa: BLE001
        return _fail_closed(f"twin_handler_error:{type(exc).__name__}")


def digital_twin_json_response(
    path: str,
    **kwargs: Any,
) -> tuple[int, str]:
    status, payload = digital_twin_http_dispatch(path, **kwargs)
    return status, json.dumps(payload, default=str)
