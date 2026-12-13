# Cloudflare live enrollment + attestation (AUD-03 / PR #19)

**Do not apply live Cloudflare or production changes from CI or agents.** This is the operator runbook for enrolling Tunnel + Access + webhook machine auth against tip `#19`. Public interactive access stays **disabled** until production security acceptance.

Timezone: Europe/Bratislava.

**Companion checklist (edge detail):** [`CLOUDFLARE_ZERO_TRUST_MANUAL.md`](./CLOUDFLARE_ZERO_TRUST_MANUAL.md)  
**Store attestation pack (sign-off tables):** project agent store `docs/pr19-cloudflare-live-enrollment.md` (AUD-03)

---

## Hold — public access disabled

| Rule | Until |
|------|--------|
| No general-user publish of interactive hostname | Operator signs production security acceptance |
| No “Everyone” / open Access bypass on interactive host | Same |
| No freeze lift / merge / NUC deploy from this doc alone | Explicit operator authorization |
| Agents must not call Cloudflare API or mutate prod tunnel/Access/WAF/DNS | Always (this stream) |

Software fail-closed remains on: with `INFRAOPS_DEPLOYMENT`/`INFRAOPS_ENV` ∈ `production|prod|release`, missing `JARVIS_CF_ACCESS_TEAM`+`JARVIS_CF_ACCESS_AUD` denies interactive/public routes (`401 cloudflare_access_misconfigured`).

---

## Enrollment sequence (operator)

### A. Origin isolation (before public DNS)

1. `JARVIS_HTTP_BIND=127.0.0.1` (default after V2.37+); tunnel target `http://127.0.0.1:8090`.
2. Named Cloudflare Tunnel; interactive hostname **HTTP Host Header** → `127.0.0.1:8090` (or `localhost:8090`).
3. No public `A`/`AAAA` on origin IP; host firewall denies WAN→8090.
4. External check: origin **8090 closed**.

### B. Access (interactive only — keep locked)

1. Access application on `jarvis.<domain>` with **MFA** allowlist (deny non-listed).
2. Set agent secrets (never git): `JARVIS_CF_ACCESS_TEAM`, `JARVIS_CF_ACCESS_AUD`.
3. Restart only after both set (production without them fails closed — expected).

### C. Webhooks (M2M — separate)

1. `jarvis-hooks.<domain>` (or Access bypass **only** for `/grafana-webhook` and `/grafana-alertmanager-webhook`).
2. Host gate: loopback rewrite **or** `JARVIS_WEBHOOK_TRUSTED_HOSTS`.
3. Bearer ≥32 ≠ admin token; production HMAC (`REQUIRE_HMAC=1`) per Zero Trust manual.
4. No session cookie / admin Bearer authorization on webhook path.

### D. WAF / rate limit

Orange-cloud + WAF + rate limits before any public interactive enable. Keep interactive Access-required.

---

## Hermetic verify (no live CF)

```bash
INFRAOPS_DEPLOYMENT=test python3 -B -m unittest \
  tests.test_sec16_f02_access_failclosed \
  tests.test_cloudflare_access_origin \
  tests.test_grafana_webhook_normalize_contract \
  tests.test_grafana_webhook_http_inbox \
  -q
```

Covers: production fail-closed, spoofed proxy headers never grant, webhook Access bypass + Host gate, authorized Bearer/HMAC delivery contracts, loopback `/health` bypass.

---

## Live smoke (operator; still no public enable)

| ID | Check | Expected |
|----|-------|----------|
| A | Prod agent missing TEAM/AUD → `/ready` | `401` `cloudflare_access_misconfigured` |
| B | TEAM+AUD set, no JWT | `401` `cloudflare_access_required` |
| C | External :8090 | Closed |
| D | Valid webhook Bearer(+HMAC) + Host | Accept; no recovery auth from payload |
| E | Admin token / cookie on webhook | Reject |

---

## Attestation (enable gate)

Record tip SHA, tunnel/hostnames (**no secrets**), and PASS on hermetic + live smoke A–E in the store pack §7.  
**Public interactive enable authorized = NO** until production security acceptance is recorded separately.

F-02 High class is **not downgraded**; Medium residual = Access-env enroll + live CF attest until signed.
