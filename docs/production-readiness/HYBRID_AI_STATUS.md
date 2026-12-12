# Hybrid AI — production readiness

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty  
**Engine rule:** no parallel AI/resolver engine — extends `resolver_ai` + existing modules.

## Provider matrix

| Provider | Role | Transport |
|----------|------|-----------|
| `openai_compat` | Local (default) | `INFRAOPS_LOCAL_AI_URL` + `/chat/completions` |
| `ollama` | Local profile | Same OpenAI-compat transport |
| `vllm` | Local profile | Same OpenAI-compat transport |
| `openai` | Cloud (default) | `https://api.openai.com/v1/responses` |
| `null` / `deterministic` | No LLM | Mode 1 deterministic recovery only |

Modes: `local_first` · `local_only` · `cloud_first` · `hybrid` (`resolver_settings.ai_mode` / `production.config` `ai.mode`).

## P0 coverage

| Gate | Status |
|------|--------|
| Provider abstraction | Wired via `resolver.architecture.ai_providers` → `resolver_ai` |
| Hybrid modes + routing | `adaptive_routing` + feedback route |
| Resilience | 60s backend circuit + offline independence |
| WoL local lifecycle | `ai_power` (idle default **1800s**) |
| 30m SLA | WoL idle + `ai.advisory_deadline_seconds` (assist only; mutation `deadline_seconds` ≥3600) |
| Incident memory RAG | Concept-vocabulary SQLite (`incident_retrieval`) — not embeddings |
| Structured safety | `requires_safety_validation=True`; recommendations never authorize mutation |
| Privacy / redaction | Cloud projection + training HMAC export |
| Cost | `reserve_cost` / `settle_cost` ledger |
| Config in one-click | `deploy/production.config.example.json` `ai` + `deploy/agent.env.example` |

## P1 coverage

| Gate | Status |
|------|--------|
| UI | AI Control Center in `ui/index.html` |
| Grafana | `monitoring/grafana/hybrid-ai.json` (+ m69 soak AI panels) |
| Training export | `training_privacy` / pipeline / UI |

## Config keys (operator)

See `deploy/agent.env.example` Hybrid AI section and `production.config.example.json` → `ai`.
