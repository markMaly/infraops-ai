# Phase 6 disposable recovery lab handoff

**Branch:** `cursor/phase6-self-healing-a519`  
**PR:** [#36](https://github.com/markMaly/infraops-ai/pull/36) draft  
**production_go:** false  
**Physical writes:** forbidden

## Why this exists

Independent recovery verification needs a reachable disposable target and a
verifier-owned live probe. The isolated compose lab is being built on a
separate draft branch and is not on `main`. This branch does not edit that
lab. Until the lab lands, Phase 6 starts a local disposable container.

## Local disposable target

- Image: `python:3.12-alpine` (override with `PHASE6_DISPOSABLE_IMAGE`)
- Server: `resolver/infrastructure/adapters/disposable_heal_target_server.py`
- Bind: `127.0.0.1` published port only
- `GET /health` — independent probe surface (`http_health` + `subject`)
- `POST /recover` — remediator command surface
- `POST /fail` — restore the failed pre-state after a failed verify
- Docker label `infraops.heal.subject` binds the container to the recovery subject

The remediator records `command_ok`. Verification ignores that result.
Recovery is verified only when the verification port itself probes
`GET /health` on a binding whose URL/target identity matches the recovery
subject. Subject-string equality alone is not enough: a remediator that
keeps the primary subject while pointing `probe_url` at a healthy decoy
fails closed (`probe_target_unbound`). Collector `probe_url` /
`container_name` / `probe_binding` redirects are ignored. An injected
collector payload is ignored even when `source` is
`verifier_owned_live_collector`.

## Probe observations

The collector source is `verifier_owned_live_collector`. It reports:

| Probe | Meaning |
|-------|---------|
| `http_health` | `GET /health` JSON `status` is healthy |
| `container_running` | Docker inspect reports the disposable container running |
| `process_active` | Docker inspect running and `http_health` healthy |

`LiveHealProbeCollector(base_url=...)` does not infer `container_running`
from HTTP reachability. Without a bound container name, inspect is
`not_inspected` and a `container_running` claim fails closed.

Unreachable targets, failed health, remediator HTTP 200 alone, caller probe
maps, injected collector payloads, decoy `probe_url` redirects, primary
subject + decoy URL bindings, subject mismatches, and self-asserted
`attested` / `live_second_source` / `independently_anchored` flags all
fail closed.

## Lab handoff (when the isolated compose lab is on main)

Do not restack this draft onto `main` while main tests are red.

When the lab branch lands:

1. Keep this probe contract (`GET /health`, collector-owned observations).
2. Point `LiveHealProbeCollector(base_url=...)` at the lab service URL
   instead of the local disposable container.
3. Keep remediator command success separate from probe evidence.
4. Leave device adapters `DEPENDENCY_BLOCKED` and `production_go=false`.
5. Do not treat lab HTTP 200 or self-asserted flags as recovery.

Env knobs for the later lab bind (unused until the lab exists):

- `PHASE6_HEAL_PROBE_URL` — lab health URL
- `PHASE6_HEAL_RECOVER_URL` — lab remediator URL
- `PHASE6_DISPOSABLE_IMAGE` — local fallback image

## Constraints

- Draft only. No merge. No fold into #39.
- Auth bind `24a1031c` and executor `9664cf65` unchanged.
- Local tests and CI green are not acceptance.
