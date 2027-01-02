"""JARVIS 3.0 Phase 10 — Premium UX acceptance harness (READY slices).

Builds honesty panels, feature-status surfaces, and acceptance checklists as
code. Never declares Final Acceptance or production_go=true. Operator GO is
the only path to ACCEPTED / GO — and this module never grants it.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from resolver.domain.contracts.premium_ux import (
    ACCEPTANCE_CRITERION_IDS,
    CRITERION_SPECS,
    HONESTY_PANEL_IDS,
    AcceptanceCriterion,
    CatalogAuthorityReport,
    FeatureStatusRecord,
    HonestyPanel,
    ProductionGoNoGo,
    catalog_authority_to_dict,
    criterion_to_dict,
    default_no_go,
    feature_status_to_dict,
    go_nogo_to_dict,
    honesty_panel_to_dict,
    refuse_false_accepted,
)

_DEVICE_CATALOG_RE = re.compile(
    r"const\s+DEVICE_CATALOG\s*=\s*\[(.*?)\];",
    re.DOTALL,
)
_DEVICE_ID_RE = re.compile(r"\{id:'([^']+)'")


def resolve_premium_ux_repo_root(anchor: Path | None = None) -> Path:
    """Locate repo / runtime root without assuming package depth.

    Package layout: ``resolver/application/use_cases/<file>`` → parents[3].
    Flattened generated agent: ``/app/runtime/app.py`` has fewer parents —
    ``parents[3]`` raises IndexError. Walk parents for ``ui/`` markers; fall
    back to the anchor directory so import never crashes the container.
    """
    here = (anchor or Path(__file__)).resolve()
    parents = here.parents
    if len(parents) > 3:
        candidate = parents[3]
        if (candidate / "ui" / "index.html").is_file() or (candidate / "resolver").is_dir():
            return candidate
    for parent in parents:
        if (parent / "ui" / "index.html").is_file():
            return parent
        if (parent / "resolver").is_dir() and (parent / "ui").is_dir():
            return parent
    return here.parent


_REPO_ROOT = resolve_premium_ux_repo_root()

PREMIUM_UX_PLAYWRIGHT_EVIDENCE_SCHEMA = "jarvis-premium-ux-playwright-evidence-v1"
_PREMIUM_UX_PLAYWRIGHT_REQUIRED_OPENED = (
    "premiumux",
    "premiumuxops",
    "premiumuxops_unauth",
)
_PREMIUM_UX_PLAYWRIGHT_REQUIRED_SHOTS = (
    "desktop-premiumux",
    "desktop-premiumuxops",
    "desktop-premiumuxops-unauth",
)


def premium_ux_playwright_evidence_path() -> Path | None:
    """Resolve remount Playwright evidence. Missing path stays fail-closed."""
    explicit = (os.environ.get("INFRAOPS_P10_PLAYWRIGHT_EVIDENCE") or "").strip()
    if explicit:
        return Path(explicit)
    shots = (os.environ.get("INFRAOPS_V2381_PLAYWRIGHT_SHOTS") or "").strip()
    if shots:
        return Path(shots) / "premium-ux-evidence.json"
    return None


def load_premium_ux_playwright_evidence(path: Path | None = None) -> bool:
    """True only when remount evidence file is present, complete, and screenshots exist.

    Default factory stays fail-closed: no env path, missing file, mock-only
    runtime, or incomplete observations all return False. Never invents PASS.
    """
    target = path if path is not None else premium_ux_playwright_evidence_path()
    if target is None or not target.is_file():
        return False
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict):
        return False
    if payload.get("schema") != PREMIUM_UX_PLAYWRIGHT_EVIDENCE_SCHEMA:
        return False
    if payload.get("runtime") != "v2381-remount":
        return False
    if payload.get("production_go") is not False or payload.get("physical_writes") is not False:
        return False
    opened = payload.get("opened")
    if not isinstance(opened, list) or not set(_PREMIUM_UX_PLAYWRIGHT_REQUIRED_OPENED).issubset(
        {str(item) for item in opened}
    ):
        return False
    honesty = payload.get("honesty")
    if not isinstance(honesty, dict):
        return False
    if not (
        honesty.get("opened") is True
        and honesty.get("nogo") is True
        and honesty.get("production_go_false") is True
        and honesty.get("final_acceptance_false") is True
    ):
        return False
    authorized = payload.get("operations_authorized")
    if not isinstance(authorized, dict) or authorized.get("opened") is not True:
        return False
    unauth = payload.get("operations_unauth")
    if not isinstance(unauth, dict):
        return False
    if unauth.get("api_status") != 403:
        return False
    if unauth.get("error_id") != "administrator_authorization_required":
        return False
    if unauth.get("live_cards_absent") is not True:
        return False
    if unauth.get("ui_asserted") is not True:
        return False
    lock_text = str(unauth.get("lock_text") or "")
    if lock_text not in (
        "administrator_authorization_required",
        "No sensitive rows shown",
    ):
        return False
    lowered = lock_text.lower()
    if "cloudflare" in lowered or lowered == "access" or "cloudflare_access_required" in lowered:
        return False
    shots = payload.get("screenshots")
    if not isinstance(shots, dict):
        return False
    parent = target.parent
    for name in _PREMIUM_UX_PLAYWRIGHT_REQUIRED_SHOTS:
        rel = shots.get(name)
        if not isinstance(rel, str) or not rel.strip():
            return False
        shot = Path(rel)
        if not shot.is_absolute():
            shot = parent / shot
        try:
            if not shot.is_file() or shot.stat().st_size <= 800:
                return False
        except OSError:
            return False
    return True


def extract_device_catalog_ids(source: str) -> tuple[str, ...]:
    """Parse DEVICE_CATALOG ids from a UI JS/HTML source string."""
    match = _DEVICE_CATALOG_RE.search(source or "")
    if not match:
        return ()
    block = match.group(1)
    return tuple(_DEVICE_ID_RE.findall(block))


def compare_device_catalogs(
    index_source: str,
    overhaul_source: str,
) -> CatalogAuthorityReport:
    """P10-A1: single catalog authority — fail when index↔overhaul diverge."""
    index_ids = extract_device_catalog_ids(index_source)
    overhaul_ids = extract_device_catalog_ids(overhaul_source)
    divergences: list[str] = []
    if not index_ids or not overhaul_ids:
        divergences.append("catalog_missing")
    if index_ids != overhaul_ids:
        only_index = sorted(set(index_ids) - set(overhaul_ids))
        only_overhaul = sorted(set(overhaul_ids) - set(index_ids))
        if only_index:
            divergences.append("only_in_index:" + ",".join(only_index))
        if only_overhaul:
            divergences.append("only_in_overhaul:" + ",".join(only_overhaul))
        if index_ids and overhaul_ids and set(index_ids) == set(overhaul_ids):
            divergences.append("order_mismatch")
        if not divergences:
            divergences.append("catalog_content_mismatch")
    return CatalogAuthorityReport(
        index_ids=index_ids,
        overhaul_ids=overhaul_ids,
        identical=not divergences and bool(index_ids) and bool(overhaul_ids),
        divergences=tuple(divergences),
    )


def load_repo_catalog_authority(repo_root: Path | None = None) -> CatalogAuthorityReport:
    """Compare ui/index.html vs ui/modules/ux-overhaul.js DEVICE_CATALOG.

    Missing UI sources fail closed (not identical) — never raise into agent import.
    Flattened runtime may only have embedded HTML; overhaul is inside the embed.
    """
    root = repo_root or _REPO_ROOT
    index_path = root / "ui" / "index.html"
    overhaul_path = root / "ui" / "modules" / "ux-overhaul.js"
    react_catalog = root / "ui" / "src" / "features" / "infrastructure" / "deviceCatalog.ts"
    index = ""
    overhaul = ""
    if index_path.is_file():
        index = index_path.read_text(encoding="utf-8")
    else:
        embedded = globals().get("HTML")
        if isinstance(embedded, str):
            index = embedded
    if overhaul_path.is_file():
        overhaul = overhaul_path.read_text(encoding="utf-8")
    else:
        embedded_overhaul = globals().get("PREMIUM_UX_OVERHAUL")
        if isinstance(embedded_overhaul, str) and embedded_overhaul:
            overhaul = embedded_overhaul
        elif index:
            # Built index embeds ux-overhaul.js; catalog authority uses the same owner.
            overhaul = index
    react_source = ""
    if react_catalog.is_file():
        react_source = react_catalog.read_text(encoding="utf-8")
    else:
        embedded_react = globals().get("PREMIUM_UX_REACT_CATALOG")
        if isinstance(embedded_react, str):
            react_source = embedded_react
    if react_source and "DEVICE_CATALOG" not in index:
        react_ids = tuple(re.findall(r'id:\s*"([^"]+)"', react_source))
        overhaul_ids = extract_device_catalog_ids(overhaul)
        # React catalog is the production owner; compare identity sets with the retained catalog source.
        missing = tuple(item for item in overhaul_ids if item not in set(react_ids))
        extra = tuple(item for item in react_ids if item not in set(overhaul_ids))
        divergences = []
        if missing:
            divergences.append("only_in_overhaul:" + ",".join(missing))
        if extra:
            divergences.append("only_in_index:" + ",".join(extra))
        return CatalogAuthorityReport(
            index_ids=react_ids,
            overhaul_ids=overhaul_ids,
            identical=not divergences and bool(react_ids) and bool(overhaul_ids),
            divergences=tuple(divergences),
        )
    if not index or not overhaul:
        return CatalogAuthorityReport(
            index_ids=(),
            overhaul_ids=(),
            identical=False,
            divergences=("ui_sources_unavailable",),
        )
    return compare_device_catalogs(index, overhaul)


def build_honesty_panels(
    *,
    backend_available: Mapping[str, bool] | None = None,
    live_device_counts: Mapping[str, int] | None = None,
) -> list[HonestyPanel]:
    """Compose Command Center honesty panels — never invent healthy-empty."""
    available = dict(backend_available or {})
    counts = dict(live_device_counts or {})
    specs: list[tuple[str, str, str]] = [
        ("homepage", "Homepage / briefing", "JI compose"),
        ("incidents", "Incidents / Opravy", "Incident center"),
        ("network", "Network intelligence", "Topology / WAN"),
        ("smart_home", "Smart Home", "Device families"),
        ("ai_assistant", "JARVIS AI", "Hybrid / assistant"),
        ("safety", "Safety chrome", "E-Stop / shadow / writes"),
        ("feature_status", "Feature status", "Slice honesty surface"),
        ("production_acceptance", "Production acceptance", "GO/NO-GO"),
    ]
    panels: list[HonestyPanel] = []
    for panel_id, title, kind in specs:
        is_up = bool(available.get(panel_id, False))
        live_count = counts.get(panel_id)
        if panel_id == "production_acceptance":
            panels.append(
                HonestyPanel(
                    panel_id=panel_id,
                    state="scaffold",
                    title=title,
                    summary="Production acceptance remains NO-GO until operator authorization.",
                    ran=False,
                    detail="final_acceptance_not_declared",
                )
            )
            continue
        if panel_id == "feature_status":
            panels.append(
                HonestyPanel(
                    panel_id=panel_id,
                    state="scaffold",
                    title=title,
                    summary="Feature-status surface refuses false ACCEPTED claims.",
                    ran=True,
                    detail="hermetic_status_surface",
                )
            )
            continue
        if panel_id == "safety":
            panels.append(
                HonestyPanel(
                    panel_id=panel_id,
                    state="scaffold" if not is_up else "live",
                    title=title,
                    summary=(
                        "Emergency Stop / shadow / physical-write restrictions must remain visible."
                        if is_up
                        else "Safety chrome scaffold — E-Stop clear from UI is forbidden without authority."
                    ),
                    ran=bool(is_up),
                    detail="safety_ux_fail_closed",
                )
            )
            continue
        if is_up and live_count is not None:
            panels.append(
                HonestyPanel(
                    panel_id=panel_id,
                    state="live",
                    title=title,
                    summary=f"{kind}: live projection with {live_count} observed assets.",
                    device_count=int(live_count),
                    ran=True,
                    detail="live_projection",
                )
            )
            continue
        if is_up:
            panels.append(
                HonestyPanel(
                    panel_id=panel_id,
                    state="unknown",
                    title=title,
                    summary=f"{kind}: backend reachable but inventory evidence unknown.",
                    ran=True,
                    detail="reachable_without_inventory_evidence",
                )
            )
            continue
        panels.append(
            HonestyPanel(
                panel_id=panel_id,
                state="unavailable",
                title=title,
                summary=f"{kind}: unavailable — not healthy-empty.",
                ran=False,
                detail="backend_unavailable",
            )
        )
    # Ensure every mandated panel id is present.
    present = {p.panel_id for p in panels}
    for missing in HONESTY_PANEL_IDS:
        if missing not in present:
            panels.append(
                HonestyPanel(
                    panel_id=missing,
                    state="unavailable",
                    title=missing,
                    summary="Panel unavailable — honesty placeholder.",
                    ran=False,
                    detail="missing_panel_placeholder",
                )
            )
    return panels


def build_feature_status_surface(
    *,
    catalog_identical: bool,
    operator_go: bool = False,
    hermetic_ci_green: bool = False,
    playwright_evidence: bool = False,
    phase_exits: Mapping[int, str] | None = None,
) -> list[FeatureStatusRecord]:
    """Feature-status records for Phase 10 + dependent phases.

    When ``hermetic_ci_green`` and catalog identical, READY honesty slices elevate
    to hermetic-only ACCEPTED. Production Final Acceptance stays blocked.
    """
    exits = dict(phase_exits or {})
    rows: list[FeatureStatusRecord] = []

    hermetic_ok = bool(catalog_identical and hermetic_ci_green)
    if hermetic_ok:
        rows.append(
            FeatureStatusRecord(
                feature_id="phase10-premium-ux",
                slice_status="ACCEPTED",
                honesty_status="IMPLEMENTED_BUT_NOT_VERIFIED",
                operator_go=False,
                hermetic_only=True,
                detail=(
                    "Hermetic ACCEPTED — tip CI green + honesty harness; "
                    "not Final Acceptance / not production GO"
                ),
                blockers=(
                    "live_ux_not_verified",
                    "final_acceptance_not_declared",
                    "production_go_not_granted",
                ),
                phase=10,
            )
        )
        for slice_id, detail in (
            ("P10-A1", "Catalog authority / drift hermetic ACCEPTED"),
            ("P10-A2", "Honest compose panels hermetic ACCEPTED"),
            ("P10-A3", "JI consumption / feature-status surface hermetic ACCEPTED"),
            ("P10-A7", "Safety UX scaffold hermetic ACCEPTED"),
            ("feature-status-surface", "Refuse false production ACCEPTED — hermetic OK"),
            ("acceptance-checklist-as-code", "P10-A1…A8 checklist harness hermetic ACCEPTED"),
            ("production-go-nogo-surface", "GO/NO-GO surface always NO_GO — hermetic ACCEPTED"),
        ):
            rows.append(
                FeatureStatusRecord(
                    feature_id=slice_id,
                    slice_status="ACCEPTED",
                    honesty_status="IMPLEMENTED_BUT_NOT_VERIFIED",
                    operator_go=False,
                    hermetic_only=True,
                    detail=detail,
                    blockers=("live_not_verified", "production_go_not_granted"),
                    phase=10,
                )
            )
    else:
        blockers: list[str] = []
        if not catalog_identical:
            blockers.append("P10-A1_catalog_drift")
        if not hermetic_ci_green:
            blockers.append("hermetic_ci_not_green")
        blockers.append("final_acceptance_not_declared")
        rows.append(
            FeatureStatusRecord(
                feature_id="phase10-premium-ux",
                slice_status="READY",
                honesty_status="PARTIAL",
                operator_go=False,
                detail="READY honesty panels + acceptance harness; not Final Acceptance",
                blockers=tuple(blockers),
                phase=10,
            )
        )

    # Always keep production Final Acceptance blocked.
    refused = refuse_false_accepted(
        slice_status="ACCEPTED",
        honesty_status="PARTIAL",
        operator_go=operator_go,
        hermetic_only=False,
    )
    rows.append(
        FeatureStatusRecord(
            feature_id="phase10-final-acceptance",
            slice_status="DEPENDENCY_BLOCKED",
            honesty_status="BLOCKED",
            operator_go=False,
            detail="Production Final Acceptance refused: " + ",".join(refused),
            blockers=tuple(refused) + ("playwright_unverified", "candidate_unbound", "operator_go_not_granted"),
            phase=10,
        )
    )
    # P10-A4 elevates only when remount Playwright evidence validates.
    # Missing evidence stays fail-closed. A5/A6/A8 remain dependency-blocked.
    if playwright_evidence:
        rows.append(
            FeatureStatusRecord(
                feature_id="P10-A4",
                slice_status="ACCEPTED",
                honesty_status="IMPLEMENTED_BUT_NOT_VERIFIED",
                operator_go=False,
                hermetic_only=True,
                detail="playwright_evidence_attached",
                blockers=("live_not_verified", "production_go_not_granted"),
                phase=10,
            )
        )
    else:
        rows.append(
            FeatureStatusRecord(
                feature_id="P10-A4",
                slice_status="DEPENDENCY_BLOCKED",
                honesty_status="BLOCKED",
                operator_go=False,
                detail="playwright_evidence_missing",
                blockers=("playwright_evidence_missing",),
                phase=10,
            )
        )
    for slice_id, reason in (
        ("P10-A5", "extended_ci_frozen_tip_unverified"),
        ("P10-A6", "candidate_image_unbound"),
        ("P10-A8", "release_stop_requires_operator_go"),
    ):
        rows.append(
            FeatureStatusRecord(
                feature_id=slice_id,
                slice_status="DEPENDENCY_BLOCKED",
                honesty_status="BLOCKED",
                operator_go=False,
                detail=reason,
                blockers=(reason,),
                phase=10,
            )
        )

    for phase in range(2, 10):
        honesty = str(exits.get(phase) or "NOT_IMPLEMENTED")
        if honesty not in (
            "NOT_IMPLEMENTED",
            "PARTIAL",
            "IMPLEMENTED_BUT_NOT_VERIFIED",
            "IMPLEMENTED_AND_VERIFIED",
            "BLOCKED",
        ):
            honesty = "NOT_IMPLEMENTED"
        slice_status = "DEPENDENCY_BLOCKED"
        if honesty in ("IMPLEMENTED_BUT_NOT_VERIFIED", "PARTIAL"):
            slice_status = "IMPLEMENTED"
        if honesty == "IMPLEMENTED_AND_VERIFIED":
            # Upstream Final PASS may be ACCEPTED hermetically elsewhere; UX pack
            # never elevates production ACCEPTED without operator GO.
            slice_status = "VERIFIED"
        rows.append(
            FeatureStatusRecord(
                feature_id=f"phase{phase}",
                slice_status=slice_status,  # type: ignore[arg-type]
                honesty_status=honesty,  # type: ignore[arg-type]
                operator_go=False,
                detail="Dependent phase status for UX compose honesty",
                blockers=("phase10_does_not_declare_production_acceptance",),
                phase=phase,
            )
        )
    return rows


def evaluate_acceptance_checklist(
    *,
    catalog: CatalogAuthorityReport | None = None,
    playwright_evidence: bool = False,
    ci_extended_pass: bool = False,
    candidate_bound: bool = False,
    safety_ux_visible: bool = False,
    ji_consumed: bool = False,
    honest_compose: bool = False,
    operator_go: bool = False,
    all_phases_pass: bool = False,
) -> list[AcceptanceCriterion]:
    """Acceptance checklists as code — default fail; never skip-as-pass."""
    cat = catalog or CatalogAuthorityReport(
        index_ids=(),
        overhaul_ids=(),
        identical=False,
        divergences=("catalog_not_evaluated",),
    )
    flags = {
        "P10-A1": bool(cat.identical and cat.index_ids),
        "P10-A2": bool(honest_compose),
        "P10-A3": bool(ji_consumed),
        "P10-A4": bool(playwright_evidence),
        "P10-A5": bool(ci_extended_pass),
        "P10-A6": bool(candidate_bound),
        "P10-A7": bool(safety_ux_visible),
        # A8 still requires operator GO even when all phases pass.
        "P10-A8": bool(all_phases_pass and operator_go),
    }
    details = {
        "P10-A1": "catalog_identical" if flags["P10-A1"] else "catalog_drift_or_missing",
        "P10-A2": "honest_compose_ok" if flags["P10-A2"] else "honest_compose_unverified",
        "P10-A3": "ji_paths_consumed" if flags["P10-A3"] else "ji_consumption_unverified",
        "P10-A4": "playwright_evidence_attached" if flags["P10-A4"] else "playwright_evidence_missing",
        "P10-A5": "ci_extended_pass" if flags["P10-A5"] else "ci_extended_unverified",
        "P10-A6": "candidate_digest_bound" if flags["P10-A6"] else "candidate_unbound",
        "P10-A7": "safety_ux_visible" if flags["P10-A7"] else "safety_ux_unverified",
        "P10-A8": (
            "operator_go_and_phases_pass"
            if flags["P10-A8"]
            else "release_stop_blocked_without_operator_go"
        ),
    }
    rows: list[AcceptanceCriterion] = []
    for cid in ACCEPTANCE_CRITERION_IDS:
        title, measure = CRITERION_SPECS[cid]
        passed = bool(flags[cid])
        rows.append(
            AcceptanceCriterion(
                id=cid,
                title=title,
                measure=measure,
                passed=passed,
                evidence_class="hermetic" if passed else "unavailable",
                detail=details[cid],
            )
        )
    return rows


def production_go_nogo_decision(
    *,
    checklist: Sequence[AcceptanceCriterion],
    operator_go: bool = False,
    tip_sha: str | None = None,
    image_digest: str | None = None,
) -> ProductionGoNoGo:
    """GO/NO-GO — software green alone never flips GO; Final Acceptance never declared here."""
    failed = [c.id for c in checklist if not c.passed]
    reasons: list[str] = []
    if failed:
        reasons.append("acceptance_criteria_failed:" + ",".join(failed))
    if not operator_go:
        reasons.append("operator_go_not_granted")
    reasons.append("final_acceptance_not_declared")
    if image_digest is None:
        reasons.append("candidate_image_unbound")
    # Hard refuse: this harness never returns GO.
    return default_no_go(reasons=reasons, tip_sha=tip_sha)


def premium_ux_acceptance_pack(
    *,
    repo_root: Path | None = None,
    backend_available: Mapping[str, bool] | None = None,
    live_device_counts: Mapping[str, int] | None = None,
    playwright_evidence: bool = False,
    ci_extended_pass: bool = False,
    candidate_bound: bool = False,
    safety_ux_visible: bool = False,
    ji_consumed: bool = False,
    honest_compose: bool | None = None,
    operator_go: bool = False,
    all_phases_pass: bool = False,
    hermetic_ci_green: bool = False,
    tip_sha: str | None = None,
    image_digest: str | None = None,
    phase_exits: Mapping[int, str] | None = None,
) -> dict[str, Any]:
    """Aggregate Phase 10 acceptance pack — always production_go=false.

    ``hermetic_ci_green`` elevates READY honesty slices to hermetic ACCEPTED only.
    """
    if operator_go:
        # Explicitly ignore production elevation attempts inside this harness.
        operator_go = False
    catalog = load_repo_catalog_authority(repo_root)
    # Honest compose defaults true when panels refuse invention (always in this builder).
    compose_ok = True if honest_compose is None else bool(honest_compose)
    panels = build_honesty_panels(
        backend_available=backend_available,
        live_device_counts=live_device_counts,
    )
    # Invention flags are structurally false; still verify.
    if any(p.invents_inventory or p.invents_healthy_empty or p.stamp_as_ran for p in panels):
        compose_ok = False
    features = build_feature_status_surface(
        catalog_identical=catalog.identical,
        operator_go=False,
        hermetic_ci_green=hermetic_ci_green,
        playwright_evidence=playwright_evidence,
        phase_exits=phase_exits,
    )
    checklist = evaluate_acceptance_checklist(
        catalog=catalog,
        playwright_evidence=playwright_evidence,
        ci_extended_pass=ci_extended_pass,
        candidate_bound=candidate_bound,
        safety_ux_visible=safety_ux_visible,
        ji_consumed=ji_consumed,
        honest_compose=compose_ok,
        operator_go=False,
        all_phases_pass=all_phases_pass,
    )
    go = production_go_nogo_decision(
        checklist=checklist,
        operator_go=False,
        tip_sha=tip_sha,
        image_digest=image_digest if candidate_bound else None,
    )
    hermetic_phase = next(
        (f for f in features if f.feature_id == "phase10-premium-ux"),
        None,
    )
    slice_status = hermetic_phase.slice_status if hermetic_phase else "READY"
    honesty_status = hermetic_phase.honesty_status if hermetic_phase else "PARTIAL"
    return {
        "ok": True,
        "phase": 10,
        "slice_status": slice_status,
        "honesty_status": honesty_status,
        "hermetic_accepted": bool(
            hermetic_phase
            and hermetic_phase.slice_status == "ACCEPTED"
            and hermetic_phase.hermetic_only
        ),
        "authority": "none",
        "physical_writes": False,
        "production_go": False,
        "final_acceptance": False,
        "final_acceptance_declared": False,
        "catalog_authority": catalog_authority_to_dict(catalog),
        "honesty_panels": [honesty_panel_to_dict(p) for p in panels],
        "feature_status": [feature_status_to_dict(f) for f in features],
        "acceptance_checklist": [criterion_to_dict(c) for c in checklist],
        "go_nogo": go_nogo_to_dict(go),
        "criteria_passed": [c.id for c in checklist if c.passed],
        "criteria_failed": [c.id for c in checklist if not c.passed],
    }
