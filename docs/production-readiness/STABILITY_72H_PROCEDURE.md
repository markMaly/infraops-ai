# §25 — 72h stability procedure (prepare only)

**Do not fabricate soak results.** Short CI jobs (`M6.9 Stability` smoke) are not 72h evidence.

## Purpose

Collect wall-clock resource/stability evidence on an authorized host after software install acceptance. This procedure does not authorize physical recovery or Mode 1 auto-recovery.

## Prerequisites

1. Software install CONDITIONAL GO at a pinned SHA.
2. Emergency Stop policy set by the operator.
3. Exclusive output directory that does not already exist (orchestrator refuses overwrite).
4. Containers / databases inventory matching production layout (or accepted lab subset).

## Command template (operator-run)

```bash
OUT="/var/lib/infraops-soak/$(date -u +%Y%m%dT%H%M%SZ)-72h"
mkdir -p /var/lib/infraops-soak
python3 -B /opt/infraops-auto/scripts/m69_stability_orchestrator.py \
  --duration 259200 \
  --interval 60 \
  --output "$OUT" \
  --container infraops-ai-agent \
  --container grafana \
  --container prometheus \
  --database /REPLACE/host-visible/history.db
```

Adjust `--container` / `--database` to the live inventory from `scripts/nuc_discovery.py` (read-only).

## Pass criteria (resource_only)

Orchestrator `evaluate()` returns `status=PASS` only when:

- Sample timeline covers ≥ duration with acceptable gaps.
- Container/database inventory stable.
- No unexplained restart_count changes.
- Memory / FD / thread growth within `LIMITS`.
- Database growth under `DB_GROWTH` and free disk above floor.

`release_authorized` remains `false` regardless of PASS.

## Evidence to retain

| Artifact | Location |
|----------|----------|
| Sample stream | `$OUT/samples.jsonl` |
| Final verdict JSON | orchestrator stdout / `$OUT` report |
| Host inventory snapshot | `nuc_discovery.py` JSON at start + end |
| Deployed commit | `/var/lib/infraops-deploy/state.json` |
| Platform contract | preflight `os_compatibility` from AUD-008 |

## Explicit non-goals

- Do not invent intermediate samples.
- Do not treat CI skipped/extended jobs as soak PASS.
- Do not enable `PRODUCTION_ROLLBACK_ADAPTERS` or multi-step enrollment based on soak alone.
- Do not merge or deploy from this document.
