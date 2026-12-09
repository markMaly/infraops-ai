# §25 — 72h stability procedure (prepare only)

**Do not fabricate soak results.** Short CI jobs (`M6.9 Stability` smoke) are **not** 72h evidence.  
**Phase XXI tip (software):** pin the operator-authorized SHA (CI green on `a8f08f7` / successor).  
**Does not authorize:** physical recovery, `PRODUCTION_*` fill, merge, or NUC deploy.

## Purpose

Collect wall-clock resource/stability evidence on an authorized host **after** software install acceptance. This procedure is observational (`release_authorized` always false).

## Prerequisites

1. Software install CONDITIONAL GO at a pinned SHA (preflight + `production_readiness.py` production scope).
2. Emergency Stop policy set by the operator (engaged or clear — document which).
3. Exclusive output directory that does not already exist (orchestrator refuses overwrite).
4. Containers / databases inventory matching production layout (or accepted lab subset) from `nuc_discovery.py`.
5. Operator acknowledgment that M6.9 CI smoke ≠ this soak.

## Pre-soak inventory (read-only)

```bash
ssh operator@192.168.7.25 'python3 -B /opt/infraops-auto/scripts/nuc_discovery.py' \
  | tee /root/infraops-nuc-inventory-pre-72h.json
python3 -B /opt/infraops-auto/scripts/production_readiness.py \
  --health-url http://127.0.0.1:8090/health \
  --ready-url http://127.0.0.1:8090/ready \
  --expected-version 2.37 \
  --expected-commit "$CANDIDATE" \
  --state-path /var/lib/infraops-deploy/state.json \
  --database "$(jq -r '.database_paths[0]' /root/infraops-deploy.json)" \
  --agent-path "$(jq -r '.agent_path' /root/infraops-deploy.json)" \
  --executor-path "$(jq -r '.executor_path' /root/infraops-deploy.json)" \
  --discover-processes \
  --scope production \
  | tee /root/infraops-ready-pre-72h.json
```

Abort if readiness is `NO_GO` for reasons other than an intentionally engaged Emergency Stop documented by the operator.

## Command template (operator-run)

```bash
OUT="/var/lib/infraops-soak/$(date -u +%Y%m%dT%H%M%SZ)-72h"
mkdir -p /var/lib/infraops-soak
# duration 259200s = 72h; interval 60s
python3 -B /opt/infraops-auto/scripts/m69_stability_orchestrator.py \
  --duration 259200 \
  --interval 60 \
  --output "$OUT" \
  --container infraops-ai-agent \
  --container grafana \
  --container prometheus \
  --database /REPLACE/host-visible/history.db
```

Adjust `--container` / `--database` to the live inventory from `scripts/nuc_discovery.py` (read-only). Do not invent container names.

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
| Pre/post `/ready` | `/root/infraops-ready-*-72h.json` |
| Platform contract | preflight `os_compatibility` from AUD-008 |

## Explicit non-goals

- Do not invent intermediate samples or backfill missing hours.
- Do not treat CI skipped/extended jobs or M6.9 smoke as soak PASS.
- Do not enable `PRODUCTION_ROLLBACK_ADAPTERS` or `PRODUCTION_MULTI_STEP_PLANS` based on soak alone.
- Do not merge or deploy from this document.
- Do not clear Emergency Stop solely to start the soak.
