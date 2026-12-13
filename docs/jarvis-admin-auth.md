# JARVIS administrator authentication

**Primary browser IdP:** Cloudflare Access JWT SSO (Zero Trust) when `JARVIS_CF_ACCESS_TEAM` + `JARVIS_CF_ACCESS_AUD` are set.  
Verified `Cf-Access-Jwt-Assertion` is required on every interactive request; identities map to enrolled RBAC roles (`admin` / `operator` / `viewer`). Unknown identities are **denied** (never auto-admin). Unsigned identity headers are ignored.

**Lab / migration only:** username/password sessions (Argon2id) + TOTP MFA when Access SSO is not primary (`JARVIS_CF_ACCESS_SSO=0` or Access unset).

Machine-to-machine callers continue to use `INFRAOPS_INTEGRATION_ADMIN_TOKEN` Bearer auth (`machine` role). Grafana webhooks use dedicated Bearer/HMAC — **not** Access JWT.

Server-side RBAC is deny-by-default. Frontend role claims are ignored.

**No public password recovery** (no forgot/reset/SMTP browser surface). Offline NUC emergency reset remains CLI-only.

## Deploy configuration

```bash
# --- Cloudflare Access SSO (primary browser IdP) ---
# JARVIS_CF_ACCESS_TEAM=your-team
# JARVIS_CF_ACCESS_AUD=your-access-application-aud-uuid
# JARVIS_CF_ACCESS_SSO=1
# JARVIS_CF_ACCESS_ROLE_MAP=admin@example.com:admin,ops@example.com:operator
# JARVIS_CF_ACCESS_ENROLLMENT_FILE=/run/secrets/jarvis_cf_access_enrollment.json

# --- Local password admin (lab / emergency CLI material) ---
JARVIS_ADMIN_USERNAME=admin
JARVIS_ADMIN_PASSWORD_FILE=/run/secrets/jarvis_admin_password
JARVIS_ADMIN_ROLE=admin
JARVIS_MFA_REQUIRED=1
JARVIS_SESSION_TTL_HOURS=12
JARVIS_SESSION_IDLE_TIMEOUT_MINUTES=30
# Optional: allow Bearer machine identity to call privileged password recovery
# JARVIS_MACHINE_ALLOW_PASSWORD_RECOVERY=0
```

Do **not** commit passwords, TOTP secrets, or Access enrollment maps with production emails into git. Prefer Docker secrets or a root-only file referenced by systemd `EnvironmentFile`.  
`JARVIS_ADMIN_PASSWORD` (inline env) is rejected — use a password file only.

## Access SSO login

1. Operator authenticates at Cloudflare Access (edge MFA per Access policy).
2. Origin validates JWT (signature, `iss`, `aud`, `exp`, `nbf`) on every protected request; JWKS cached with refresh on unknown `kid`.
3. `GET /auth/session` bootstraps a CSRF-bound app session for an **enrolled** identity.
4. Profile UI shows Cloudflare Access email/role; logout clears the app session and redirects to Access logout.

Production/release without TEAM+AUD → fail closed (`cloudflare_access_misconfigured`). Missing/invalid JWT → deny. JWKS outage with empty cache → deny. Never auto-fallback to unauthenticated.

## Lab password login (SSO not primary)

`POST /auth/login` JSON: `{username, password, totp, next?}`. Sessions are HttpOnly + CSRF; MFA codes are required when enrolled. Invalid login returns `Invalid credentials.` When Access SSO is primary, this endpoint returns `sso_required`.

## Offline NUC emergency password reset (CLI only)

```bash
python3 -B scripts/jarvis_admin_init.py --force --operator "$USER" --show-mfa-uri
# or --password-file /path/to/new-secret
```

`--force` is explicit privileged recovery: audited, revokes browser sessions, and rotates MFA. Interactive password entry uses getpass (never argv).  
HTTP privileged `/auth/recovery` (admin permission) is **not** a public forgot-password flow. Machine Bearer cannot use it unless `JARVIS_MACHINE_ALLOW_PASSWORD_RECOVERY=1`.

After enabling Access SSO in production, revoke obsolete password browser sessions (operator runbook / `revoke_obsolete_password_sessions_for_sso`).

## Fail closed

- Production/release requires Access TEAM+AUD + valid JWT for interactive/public routes.
- Access SSO enrollment map empty → no browser API identity (deny).
- If local password auth is used (SSO off) and administrator auth is not initialized, privileged browser APIs stay denied.
- The UI does not fall back to Unlock/API token prompts.
- Cloudflare outage / JWKS failure never opens unauthenticated access.
