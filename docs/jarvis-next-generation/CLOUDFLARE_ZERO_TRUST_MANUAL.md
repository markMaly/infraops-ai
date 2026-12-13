# Cloudflare Zero Trust — manual operator checklist (SEC-06 / SEC-16 F-02)

**Do not apply these from CI or agents.** This document is the required **manual** Cloudflare / edge configuration for internet-exposed JARVIS on PR #19. No live Cloudflare API, dashboard, or production tunnel changes are performed by automation unless an operator explicitly authorizes them.

Timezone for acceptance notes: Europe/Bratislava.

## Software control vs manual steps (F-02 architecture)

| Layer | Role |
|-------|------|
| **Software (mandatory)** | When `INFRAOPS_DEPLOYMENT` / `INFRAOPS_ENV` is `production` / `prod` / `release`, origin **fails closed** unless `JARVIS_CF_ACCESS_TEAM` + `JARVIS_CF_ACCESS_AUD` are set **and** interactive/public requests present a valid `Cf-Access-Jwt-Assertion`. Missing config → `401 cloudflare_access_misconfigured`. This is the durable control against direct public-origin bypass; operator attestation alone is **not** sufficient. |
| **Manual CF (complementary)** | Tunnel-only ingress, Access app + MFA enrollment, WAF/rate-limit, port deny — required for a complete edge posture, but **not** the sole F-02 control. |
| **M2M webhooks** | Separate path: Access JWT bypass + Host gate + Bearer/HMAC (SEC-07). Not weakened by the fail-closed interactive gate. |
| **Bind** | Default / recommended `JARVIS_HTTP_BIND=127.0.0.1` (tunnel-friendly). |

`JARVIS_CF_ACCESS_REQUIRED=0` is **ignored** under production/release labels — operators cannot disable the fail-closed mandate there. Non-production (e.g. `INFRAOPS_DEPLOYMENT=test`) may run without Access for CI/lab; set `JARVIS_CF_ACCESS_REQUIRED=1` to force the same fail-closed posture in staging.

## Goals (F-02 High — severity not downgraded)

| Goal | Requirement |
|------|-------------|
| No direct origin | Agent HTTP not reachable from the public Internet except via Cloudflare Tunnel |
| Admin behind Access + MFA | Interactive JARVIS UI/API requires Cloudflare Access with MFA |
| Origin validates Access | Production/release **requires** TEAM+AUD; rejects missing/invalid JWT on **public + admin** routes |
| Separate M2M webhooks | Grafana webhooks bypass Access JWT but **must** pass Host gate (`valid()` loopback Host **or** `JARVIS_WEBHOOK_TRUSTED_HOSTS`) + Bearer/HMAC |
| WAF / DDoS / rate limit | Cloudflare WAF + rate limiting on public hostnames |
| No spoofed proxy headers | Origin never trusts `X-Forwarded-*` / `CF-Connecting-IP` for auth |
| Restrict ports | Origin listens on loopback (or private Docker network) only; tunnel connector is the sole ingress |

**Software control (tip):** `resolver/cloudflare_access.py` → `origin_access_gate` / `access_misconfigured` in generated V2.38 `do_GET`/`do_POST`. Loopback `/health` may bypass Access for local probes. Live CF dashboard changes remain **manual only**.

**AUD-03 live enrollment + attestation (ordered runbook + hold):** [`CLOUDFLARE_LIVE_ENROLLMENT.md`](./CLOUDFLARE_LIVE_ENROLLMENT.md) — public interactive access stays **disabled** until operator production security acceptance. Agents do not perform live CF/API changes.

## A. Tunnel (cloudflared)

1. Create / use a **named** Cloudflare Tunnel bound to the NUC (or approved edge host).
2. Publish **two** public hostnames (recommended split):
   - `jarvis.<your-domain>` → interactive UI/API → `http://127.0.0.1:8090` (or `JARVIS_HTTP_BIND`)
   - `jarvis-hooks.<your-domain>` → webhook only → same origin **or** a dedicated local port if split later
3. Origin request settings for the interactive hostname:
   - **HTTP Host Header** = `127.0.0.1:8090` (or `localhost:8090`) so JARVIS `valid()` Host checks pass
   - No public `A`/`AAAA` on the origin IP
4. On the NUC agent env:
   - `JARVIS_HTTP_BIND=127.0.0.1` (**default** after V2.37+ upgrade / deploy runtime bind; do **not** leave `0.0.0.0` on internet-facing hosts — SEC-16 F-03)
   - `JARVIS_TRUSTED_HOSTS=jarvis.<your-domain>`
5. Confirm from an external network: origin port **8090** is **not** reachable without the tunnel.

## B. Cloudflare Access JWT SSO (primary browser IdP) + MFA

Access JWT is the **primary browser IdP** (software). Public local password recovery is cancelled. Offline NUC CLI password reset remains available.

1. Access application covering `jarvis.<your-domain>` (all paths except any explicitly documented public shell if required).
2. Policy: allow listed operators / IdP groups **with MFA**.
3. Session duration short enough for operator risk appetite; require re-auth for sensitive changes if supported.
4. Set on the agent (secrets via secret files / env, never git) — **required** when `INFRAOPS_DEPLOYMENT=production|prod|release`:
   - `JARVIS_CF_ACCESS_TEAM=<team-name>`
   - `JARVIS_CF_ACCESS_AUD=<Access application AUD>`
   - `JARVIS_CF_ACCESS_SSO=1` (default when TEAM+AUD set)
   - `JARVIS_CF_ACCESS_ROLE_MAP=admin@example.com:admin,...` **or** enrollment JSON file (never auto-admin)
5. Smoke:
   - Production without TEAM/AUD → origin returns `401` / `cloudflare_access_misconfigured` on interactive/public routes
   - Request without Access JWT (config present) → `401` / `cloudflare_access_required`
   - Browser through Access login → `/auth/session` bootstraps enrolled identity (profile shows CF email/role)
   - Logout clears app session and redirects to Access logout URL
   - JWKS/CDN outage with empty cache → deny (no unauthenticated fallback)
   - Migration only: `JARVIS_CF_ACCESS_SSO=0` keeps password+session behind the JWT gate

## C. Webhook hostname (M2M — SEC-07)

1. Separate public hostname `jarvis-hooks.<your-domain>` (or path-restricted Access bypass **only** for `/grafana-webhook` and `/grafana-alertmanager-webhook`).
2. **Do not** put Grafana contact-point credentials on the interactive Access application.
3. Origin machine auth (already in software):
   - `Authorization: Bearer <INFRAOPS_GRAFANA_WEBHOOK_TOKEN>` (≥32, **≠** `INFRAOPS_INTEGRATION_ADMIN_TOKEN`)
   - Production: set `INFRAOPS_GRAFANA_WEBHOOK_HMAC_SECRET` (≥32) and `INFRAOPS_GRAFANA_WEBHOOK_REQUIRE_HMAC=1`
   - Headers: `X-InfraOps-Webhook-Timestamp`, `X-InfraOps-Webhook-Signature: v1=<hex>`
4. Grafana contact point must send Bearer (+ HMAC headers if using a proxy that can sign). If Grafana cannot HMAC, terminate HMAC at a small signing sidecar **or** keep Bearer + Cloudflare rate limit + IP allowlist for Grafana Cloud egress — document the residual.
5. Webhook path **must not** accept JARVIS session cookies or admin Bearer.
6. Host gate: tunnel rewrite to loopback **or** list public hooks host in `JARVIS_WEBHOOK_TRUSTED_HOSTS`.

## D. WAF / DDoS / rate limiting

1. Enable Cloudflare proxy (orange cloud) on both public hostnames.
2. Managed WAF ruleset appropriate for JSON APIs + HTML admin.
3. Rate limit rules (examples — tune per site):
   - Interactive `/auth/login`: tight (e.g. low requests/minute per IP)
   - Webhook hostname: higher but bounded; alert on spikes
4. Bot Fight / Super Bot Fight only if they do not break Access or Grafana delivery.
5. Enable DDoS L7 protection defaults; do not disable for “convenience.”

## E. Ports & network

| Item | Manual action |
|------|----------------|
| Agent bind | `JARVIS_HTTP_BIND=127.0.0.1` (or private compose network + no published host port) |
| Host firewall | Deny WAN → 8090; allow only local `cloudflared` / localhost |
| SSH / admin | Separate jump host / Tailscale / CF WARP — not the JARVIS tunnel |
| Metrics | Prefer private scrape; if public, Access or mTLS |

## F. Spoofed proxy headers

- Origin auth uses Host + Access JWT + session/CSRF or dedicated webhook Bearer/HMAC.
- Login rate limits use TCP `client_address` (tunnel peer = localhost), **not** `X-Forwarded-For` / `CF-Connecting-IP`.
- Do **not** enable middleware that sets auth identity from forwarded IP headers.
- Spoofed proxy headers **never** satisfy `origin_access_gate` when Access is required/misconfigured.

## G. Operator verification (no automation)

- [ ] External port scan: origin 8090 closed
- [ ] `INFRAOPS_DEPLOYMENT=production` with TEAM+AUD set on agent
- [ ] Interactive host requires Access + MFA
- [ ] Origin rejects interactive/public without Access JWT (`cloudflare_access_required`)
- [ ] Origin rejects production boot posture without TEAM+AUD (`cloudflare_access_misconfigured`) — software gate
- [ ] Webhook host accepts only machine auth; rejects admin token / cookies
- [ ] Oversize / missing Content-Length / TE rejected
- [ ] Duplicate webhook delivery idempotent (no recovery bypass)
- [ ] WAF + rate-limit rules present on both hostnames

## Out of scope for agents

- Creating/updating Cloudflare tunnels, Access apps, DNS, WAF, or rate-limit rules via API
- Writing production secrets into git or reports
- Deploying to NUC / lifting freeze
