# Secret rotation and exposure response (SEC-10)

**Scope:** JARVIS / InfraOps AI on PR #19. Never commit secret values. Never paste live credentials into tickets, chat, AI prompts, or CI logs.

## Inventory (injection only — no values here)

| Material | Injection path | Notes |
|----------|----------------|-------|
| OpenAI API key | `/run/secrets/openai` (file mount) | Do **not** set `OPENAI_API_KEY` in env files |
| JARVIS admin password | `JARVIS_ADMIN_PASSWORD_FILE` → Docker/systemd secret | Init/reset via `scripts/jarvis_admin_init.py` |
| Grafana admin (staging) | Compose secret `grafana_admin_password` | Staging placeholder only |
| Grafana API / webhook tokens | env file paths / dedicated webhook token | Webhook token ≠ admin Bearer |
| Integration adapters | per-adapter credentials in production config / secret files | One credential set per adapter; no shared passwords across adapters |
| SQLite backups / exports | `/var/lib/infraops-sqlite-backup` (0700) | UMask 0077; no world-readable exports |

## Rotation procedure (operator)

1. **Generate** a new secret out-of-band (password manager / `openssl rand -hex 32`).
2. **Write** to the secret file path with mode `0600` (or Docker secret / systemd credential).
3. **Restart** only the consuming unit/container after the file is in place.
4. **Revoke** the previous secret at the provider (OpenAI, Atlassian, Cloudflare, etc.).
5. **Verify** `/ready` / adapter probes without printing secret values; confirm redaction in logs.
6. **Record** rotation time in the operator log (no secret material).

## If a secret was exposed

1. **Revoke immediately** at the issuer.
2. Rotate to a new value (steps above).
3. Purge from chat/ticket/CI artifacts if copies exist (treat history as hostile).
4. Review access logs for misuse; keep Emergency Stop engaged if mutation risk is unclear.
5. Do **not** re-commit redacted “examples” that still contain real fragments.

## Deploy injection rules

- Candidate/deploy sandboxes strip inherited API keys, SSH agents, and production tokens (`candidate_environment`).
- Never mount `/var/run/docker.sock` into staging or candidate smoke containers.
- Backups use mode `0700` directories and `0600` files; exports inherit the same policy.
