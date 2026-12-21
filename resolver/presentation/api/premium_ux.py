"""Premium UX REST API — presentation shaping only.

Honesty / acceptance GETs may be unauthenticated (no sensitive infra payload).
Operational compose under /api/premium-ux/operations* requires admin auth —
never exposes twin/incident/prediction/backup/security payloads anonymously.

physical_writes always false. production_go always false. Never declares Final Acceptance.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import parse_qs, urlparse


def _fail_closed(reason: str, status: int = 503) -> tuple[int, dict[str, Any]]:
    return status, {
        "ok": False,
        "error": reason,
        "error_id": reason,
        "authority": "none",
        "physical_writes": False,
        "production_go": False,
        "final_acceptance": False,
    }


def _ok(payload: Mapping[str, Any]) -> tuple[int, dict[str, Any]]:
    body = dict(payload)
    body.setdefault("ok", True)
    body["authority"] = "none"
    body["physical_writes"] = False
    body["production_go"] = False
    body["final_acceptance"] = False
    return 200, body


def premium_ux_http_dispatch(
    path: str,
    *,
    method: str = "GET",
    query: Mapping[str, str] | None = None,
    body: Mapping[str, Any] | None = None,
    pack_factory: Callable[[], Mapping[str, Any]] | None = None,
    operations_factory: Callable[[], Mapping[str, Any]] | None = None,
    authorized: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Dispatch /api/premium-ux/* and /premium-ux/* routes.

    Honesty/acceptance reads are available without admin auth.
    Operational screens require ``authorized`` — unauthenticated GETs get 403
    without screen payloads.
    POST that attempts to flip GO/ACCEPTED is always refused.
    """
    method_u = method.upper()
    if method_u not in ("GET", "POST"):
        return _fail_closed("method_not_allowed", 405)

    parsed = urlparse(path)
    route = parsed.path.rstrip("/") or "/"
    qs = {k: (v[0] if v else "") for k, v in parse_qs(parsed.query).items()}
    if query:
        qs.update({str(k): str(v) for k, v in query.items()})

    aliases = {
        "/premium-ux": "/api/premium-ux",
        "/premium-ux/status": "/api/premium-ux/status",
        "/premium-ux/acceptance": "/api/premium-ux/acceptance",
        "/premium-ux/honesty-panels": "/api/premium-ux/honesty-panels",
        "/premium-ux/feature-status": "/api/premium-ux/feature-status",
        "/premium-ux/go-nogo": "/api/premium-ux/go-nogo",
        "/premium-ux/catalog-authority": "/api/premium-ux/catalog-authority",
        "/premium-ux/operations": "/api/premium-ux/operations",
    }
    route = aliases.get(route, route)
    # /premium-ux/operations/<screen> alias
    if route.startswith("/premium-ux/operations/"):
        route = "/api/premium-ux/operations/" + route.split("/premium-ux/operations/", 1)[1]
    if not route.startswith("/api/premium-ux"):
        return _fail_closed("not_found", 404)

    # Refuse any POST that tries to declare acceptance / flip GO.
    if method_u == "POST":
        payload = body or {}
        if payload.get("final_acceptance") or payload.get("production_go") or payload.get("decision") == "GO":
            return _fail_closed("final_acceptance_refused", 403)
        if str(payload.get("slice_status") or "").upper() == "ACCEPTED":
            return _fail_closed("false_accepted_refused", 403)
        if not authorized:
            return _fail_closed("administrator_authorization_required", 403)
        return _fail_closed("premium_ux_mutations_not_supported", 405)

    # --- Auth-gated operational compose (Workstream I) ---
    if route == "/api/premium-ux/operations" or route.startswith("/api/premium-ux/operations/"):
        if not authorized:
            # Explicitly omit screens — no sensitive infrastructure leakage.
            return _fail_closed("administrator_authorization_required", 403)
        if operations_factory is None:
            return _fail_closed("premium_ux_operations_unavailable")
        try:
            ops = dict(operations_factory())
        except Exception as exc:  # noqa: BLE001
            return _fail_closed(f"premium_ux_operations_failed:{type(exc).__name__}")
        ops["production_go"] = False
        ops["final_acceptance"] = False
        ops["authority"] = "none"
        ops["physical_writes"] = False
        ops["sensitive"] = True
        if route == "/api/premium-ux/operations":
            return _ok(ops)
        screen_id = route.rsplit("/", 1)[-1]
        screens = ops.get("screens") or []
        match = next(
            (s for s in screens if isinstance(s, dict) and s.get("screen_id") == screen_id),
            None,
        )
        if match is None:
            return _fail_closed("operational_screen_not_found", 404)
        return _ok({"screen": match, "sensitive": True})

    if pack_factory is None:
        return _fail_closed("premium_ux_pack_unavailable")

    try:
        pack = dict(pack_factory())
    except Exception as exc:  # noqa: BLE001
        return _fail_closed(f"premium_ux_pack_failed:{type(exc).__name__}")

    # Hard honesty overlays — never trust a factory that elevates GO/ACCEPTED.
    pack["production_go"] = False
    pack["final_acceptance"] = False
    pack["final_acceptance_declared"] = False
    pack["authority"] = "none"
    pack["physical_writes"] = False
    if isinstance(pack.get("go_nogo"), dict):
        pack["go_nogo"] = {
            **pack["go_nogo"],
            "decision": "NO_GO",
            "production_go": False,
            "final_acceptance": False,
            "operator_authorized": False,
        }

    if route in ("/api/premium-ux", "/api/premium-ux/status"):
        return _ok(
            {
                "phase": pack.get("phase", 10),
                "slice_status": pack.get("slice_status", "READY"),
                "honesty_status": pack.get("honesty_status", "PARTIAL"),
                "hermetic_accepted": bool(pack.get("hermetic_accepted")),
                "production_go": False,
                "final_acceptance": False,
                "criteria_passed": pack.get("criteria_passed") or [],
                "criteria_failed": pack.get("criteria_failed") or [],
                "go_nogo": pack.get("go_nogo"),
            }
        )

    if route == "/api/premium-ux/acceptance":
        return _ok(
            {
                "acceptance_checklist": pack.get("acceptance_checklist") or [],
                "criteria_passed": pack.get("criteria_passed") or [],
                "criteria_failed": pack.get("criteria_failed") or [],
                "go_nogo": pack.get("go_nogo"),
            }
        )

    if route == "/api/premium-ux/honesty-panels":
        return _ok({"honesty_panels": pack.get("honesty_panels") or []})

    if route == "/api/premium-ux/feature-status":
        rows = pack.get("feature_status") or []
        # Strip dishonest production ACCEPTED; allow hermetic_only ACCEPTED.
        cleaned = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            item = dict(row)
            hermetic = bool(item.get("hermetic_only"))
            if (
                item.get("slice_status") == "ACCEPTED"
                and not item.get("operator_go")
                and not hermetic
            ):
                item["slice_status"] = "DEPENDENCY_BLOCKED"
                item["honesty_status"] = "BLOCKED"
                item["detail"] = "false_accepted_stripped"
            if hermetic:
                item["operator_go"] = False
                item["hermetic_only"] = True
            else:
                item["operator_go"] = False
            cleaned.append(item)
        return _ok({"feature_status": cleaned})

    if route == "/api/premium-ux/go-nogo":
        return _ok({"go_nogo": pack.get("go_nogo")})

    if route == "/api/premium-ux/catalog-authority":
        return _ok({"catalog_authority": pack.get("catalog_authority")})

    return _fail_closed("not_found", 404)


def default_pack_factory(
    repo_root: Path | None = None,
    *,
    hermetic_ci_green: bool = False,
) -> Callable[[], Mapping[str, Any]]:
    """Lazy factory so presentation does not import domain at module load.

    ``hermetic_ci_green`` elevates READY honesty slices to hermetic ACCEPTED only.
    """

    def _factory() -> Mapping[str, Any]:
        pack_fn = globals().get("premium_ux_acceptance_pack")
        if not callable(pack_fn):
            from resolver.application.use_cases.premium_ux_acceptance import (
                premium_ux_acceptance_pack as pack_fn,
            )

        evidence_fn = globals().get("load_premium_ux_playwright_evidence")
        if not callable(evidence_fn):
            try:
                from resolver.application.use_cases.premium_ux_acceptance import (
                    load_premium_ux_playwright_evidence as evidence_fn,
                )
            except Exception:
                evidence_fn = None
        playwright_evidence = bool(evidence_fn()) if callable(evidence_fn) else False
        return pack_fn(
            repo_root=repo_root,
            hermetic_ci_green=hermetic_ci_green,
            playwright_evidence=playwright_evidence,
        )

    return _factory


def default_operations_factory(
    *,
    database: str | None = None,
    providers: Mapping[str, Callable[[], Mapping[str, Any] | None]] | None = None,
    use_default_providers: bool = True,
) -> Callable[[], Mapping[str, Any]]:
    """Factory for auth-gated operational compose pack."""

    def _factory() -> Mapping[str, Any]:
        import os

        pack_fn = globals().get("premium_ux_operations_pack")
        if not callable(pack_fn):
            from resolver.application.use_cases.premium_ux_operations import (
                premium_ux_operations_pack as pack_fn,
            )

        db = database or os.environ.get("INFRAOPS_AGENT_DATABASE") or None
        return pack_fn(
            providers=providers,
            database=db,
            use_default_providers=use_default_providers,
        )

    return _factory


def premium_ux_json_response(path: str, **kwargs: Any) -> tuple[int, str]:
    status, payload = premium_ux_http_dispatch(path, **kwargs)
    return status, json.dumps(payload, default=str)
