"""V2.39 M1 — runtime.py decomposition *design* contracts.

Bodies stay in ``resolver.runtime`` until sequenced extract PRs. This module is
the slice map and honesty flags only: it does not implement ticks, ingest, or AI.

Exact image ``sha256:f98a2ed9…`` is V2.38-only. This package must not claim a
new Exact bind or treat JI façades as functional.
"""
from __future__ import annotations

from dataclasses import dataclass

# V2.38 Exact identity — do not rebuild or rebind from this branch.
V238_EXACT_IMAGE_ID = (
    "sha256:f98a2ed9830e4773d686304f645348f6e1801535b83e8a496fbbfef5c193ebca"
)
V239_REBUILD_EXACT = False
V239_PYPROJECT_MUST_REMAIN = "2.38.0"

# Product honesty: AUD-R6-07. Do not flip until behavior tests on the JI surface.
JI_FUNCTIONAL_COUNT = 0
JI_API_FACADES = ("JI-01", "JI-06", "JI-12", "JI-14", "JI-15")
JI_ADVISORY_PANELS = (
    "JI-02",
    "JI-03",
    "JI-04",
    "JI-05",
    "JI-07",
    "JI-08",
    "JI-09",
    "JI-10",
    "JI-11",
    "JI-13",
)


@dataclass(frozen=True)
class RuntimeSlice:
    """One planned extract from resolver.runtime — not a second engine."""

    slice_id: str
    symbols: tuple[str, ...]
    extract_order: int
    note: str


# Order is the only authorized extract sequence. Do not dump-split in one PR.
RUNTIME_SLICES: tuple[RuntimeSlice, ...] = (
    RuntimeSlice(
        slice_id="ingest",
        symbols=("resolver_ingest",),
        extract_order=1,
        note="Grafana/AutoResolver ingest path; keep UX-19 inbox owner.",
    ),
    RuntimeSlice(
        slice_id="worker_health",
        symbols=(
            "resolver_worker_restarted",
            "resolver_worker_stalled",
            "resolver_worker_heartbeat",
            "resolver_worker_health",
        ),
        extract_order=2,
        note="Worker liveness only; not admission.",
    ),
    RuntimeSlice(
        slice_id="ai_transport",
        symbols=("resolver_ai",),
        extract_order=3,
        note="Globals-bridge AI glue; Hybrid remains advisory.",
    ),
    RuntimeSlice(
        slice_id="service_tick",
        symbols=("resolver_service_tick",),
        extract_order=4,
        note="OS/service auto tick; mutations still via admission.",
    ),
    RuntimeSlice(
        slice_id="network_tick",
        symbols=("resolver_network_auto_tick",),
        extract_order=5,
        note="Network auto tick; no Multi-WAN V10 overwrite.",
    ),
    RuntimeSlice(
        slice_id="maintenance_tick",
        symbols=("resolver_maintenance_tick",),
        extract_order=6,
        note="Maintenance/preventive tick; not ML.",
    ),
    RuntimeSlice(
        slice_id="docker_tick",
        symbols=("resolver_docker_tick",),
        extract_order=7,
        note="Docker target tick; freeze registries stay empty.",
    ),
    RuntimeSlice(
        slice_id="tick_orchestrator",
        symbols=("resolver_tick",),
        extract_order=8,
        note="Last. Do not relocate resolver_tick until slices 1–7 have owners.",
    ),
)

MAX_STUB_LINES = 48
RUNTIME_MONOLITH_MIN_LOC = 3000
RUNTIME_MONOLITH_MAX_LOC = 6000
IMPLEMENTATION_MODULE = "resolver.runtime"


def slice_ids() -> tuple[str, ...]:
    return tuple(s.slice_id for s in RUNTIME_SLICES)


def snapshot() -> dict[str, object]:
    return {
        "implementation": IMPLEMENTATION_MODULE,
        "dump_split_forbidden": True,
        "v239_rebuild_exact": V239_REBUILD_EXACT,
        "v238_exact_image_id": V238_EXACT_IMAGE_ID,
        "ji_functional_count": JI_FUNCTIONAL_COUNT,
        "ji_api_facades": list(JI_API_FACADES),
        "ji_advisory_panels": list(JI_ADVISORY_PANELS),
        "slices": [
            {
                "slice_id": s.slice_id,
                "symbols": list(s.symbols),
                "extract_order": s.extract_order,
                "note": s.note,
            }
            for s in RUNTIME_SLICES
        ],
    }
