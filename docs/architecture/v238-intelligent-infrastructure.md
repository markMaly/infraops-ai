# V2.38 Intelligent Infrastructure (first wave)

## Scope

| ID | Feature | Module / surface |
|----|---------|------------------|
| F1 | Hybrid AI Engine | `resolver/hybrid_ai_engine.py`, `/hybrid-ai` |
| F2 | Intelligent Discovery | `resolver/intelligent_discovery.py`, `/intelligent-discovery` |
| F10 | Command Center UI | `ui/modules/ux-overhaul.js` (Command Center nav) |
| F11 | AI Infrastructure Assistant | `resolver/infrastructure_assistant.py`, `/infrastructure-assistant` |

## API

### `GET /hybrid-ai`
Admin-authorized engine snapshot: provider matrix, selection, health, budget, safety flags. Cloud-only without GPU is a first-class mode.

### `GET /intelligent-discovery`
Admin-authorized catalog + persisted inventory. Read-only; `auto_enroll=false`.

### `POST /intelligent-discovery`
Body: `{ "observations": [...], "enrollment": [...] }`. Classifies supplied observations only. When `observations` is omitted/null, returns `status=unavailable` — never invents devices or zeros.

### `GET /infrastructure-assistant`
Capability document (claim kinds, never-list).

### `POST /infrastructure-assistant`
Body: `{ "question": "...", "inventory"?, "incidents"?, "telemetry"?, "evidence_packs"?, "nl_enrollment"?, "hybrid_report"? }`.
Response separates **Confirmed**, **Hypothesis**, and **Unknown**. Smart-home actuation stays blocked.

## Safety

- Recommendations never authorize mutation.
- Discovery never auto-enrolls or writes to devices.
- Smart home (locks/heating/cameras/security) never auto-acts.
- Emergency stop, enrollment, fencing, and operating-mode gates unchanged.
- No NUC / physical write path in this wave.

## Migration

`upgrades/upgrade-infraops-v238.py` embeds modules and ensures tables:

- `hybrid_ai_cache`
- `hybrid_ai_token_usage`
- `intelligent_discovery_inventory`

V2.37 → V2.38 via deploy manifest upgrade route.
