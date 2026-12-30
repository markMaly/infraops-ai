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
| `null` / `deterministic` | No LLM | Mode 1 / offline |

Local inference defaults to loopback. A non-loopback private server requires an exact
`INFRAOPS_AI_LOCAL_TRUSTED_ENDPOINTS` JSON mapping from configured endpoint URL to
approved private IPs; DNS answers are pinned and redirects are rejected. Provider
registry identity is explicit and separate: configure `INFRAOPS_AI_LOCAL_PROVIDER_ID`,
`INFRAOPS_AI_LOCAL_DEPLOYMENT_ID`, `INFRAOPS_AI_CLOUD_PROVIDER_ID`, and
`INFRAOPS_AI_CLOUD_DEPLOYMENT_ID` as applicable. Only Ollama currently supports
verified deployment acceptance, which requires the exact active registry observation,
configured HTTPS endpoint, live manifest digest, registered artifact digest and a
fresh passing benchmark. The model registry panel offers explicit revalidation for the
configured active deployment; the server obtains the live digest and reruns acceptance
checks, without allowing the UI to provide or override artifact identity. Other local
providers and cloud providers stay fail-closed. Reported provider model identities must
match the requested model or an explicit provider alias; omitted claims remain unknown.
No cloud artifact digest or unverified

tariff is invented. The source and generated V2.38 runtime share an OpenAI-only versioned
tariff catalog and snapshot new reservations. Anthropic and Gemini remain blocked because
no verified provider tariffs are enrolled, and actual provider billing verification
remains a release limitation.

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
