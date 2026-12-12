# Hybrid AI — production RC readiness

**Branch:** `fix/bug-201-202-forward-quarantine` (PR #3)  
**Freeze:** no merge · no NUC · no physical · `PRODUCTION_*` empty  
**Engine rule:** no parallel AI/resolver engine — extends `resolver_ai` + existing modules.

## Modes

| Mode | Backends |
|------|----------|
| `local_first` | local → cloud |
| `local_only` | local |
| `cloud_first` | cloud → local |
| `cloud_only` | cloud (no local GPU required) |
| `hybrid` | incident-aware adaptive order |
| `offline` | no LLM — deterministic Mode 1 only |

## Provider matrix

| Provider | Role | Transport |
|----------|------|-----------|
| `openai_compat` | Local (default) | `INFRAOPS_LOCAL_AI_URL` + `/chat/completions` |
| `ollama` | Local profile | Same OpenAI-compat transport |
| `vllm` | Local profile | Same OpenAI-compat transport |
| `openai` | Cloud (default) | `https://api.openai.com/v1/responses` |
| `null` / `deterministic` | No LLM | Mode 1 / offline / offline |

## SLA

- **1800s** WoL idle (`ai_power`) + advisory assist deadline (`ai.advisory_deadline_seconds`)
- Mutation `deadline_seconds` remains ≥3600 (unchanged)

## Deploy + observability

| Artifact | Role |
|----------|------|
| `deploy/production.config.example.json` → `ai` | One-click AI block + `cloud_only_install` |
| `deploy/ai.cloud-only.env.example` | Cloud-only EnvironmentFile profile |
| `deploy/agent.env.example` | Hybrid AI env keys |
| `monitoring/grafana/hybrid-ai.json` | Grafana panels |
| `monitoring/prometheus/hybrid-ai.rules.yml` | Backend down / latency alerts |
| `tests/test_hybrid_ai_e2e_matrix.py` | **22** hermetic E2E cases |

## Result target

**HYBRID_AI_PRODUCTION_RC_READY** once CI is green on the closure tip.
