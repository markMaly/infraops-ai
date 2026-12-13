# JARVIS administrator authentication

Browser administration uses **username/password sessions** (Argon2id) plus **TOTP MFA**.  
Machine-to-machine callers continue to use `INFRAOPS_INTEGRATION_ADMIN_TOKEN` Bearer auth (`machine` role).

Server-side RBAC is deny-by-default (`admin` / `operator` / `viewer` / `machine`). Frontend role claims are ignored.

## Deploy configuration

```bash
JARVIS_ADMIN_USERNAME=admin
JARVIS_ADMIN_PASSWORD_FILE=/run/secrets/jarvis_admin_password
JARVIS_ADMIN_ROLE=admin
JARVIS_MFA_REQUIRED=1
JARVIS_SESSION_TTL_HOURS=12
JARVIS_SESSION_IDLE_TIMEOUT_MINUTES=30
# Optional: allow Bearer machine identity to call privileged password recovery
# JARVIS_MACHINE_ALLOW_PASSWORD_RECOVERY=0
```

Do **not** commit passwords or TOTP secrets. Prefer Docker secrets or a root-only file referenced by systemd `EnvironmentFile`.  
`JARVIS_ADMIN_PASSWORD` (inline env) is rejected — use a password file only.

## First-time initialization

```bash
# Create /run/secrets/jarvis_admin_password (mode 0600), then:
python3 -B scripts/jarvis_admin_init.py --from-env-file --show-mfa-uri
```

Enroll the printed `otpauth://` URI in an authenticator app immediately. Routine deploys call the same path with **no overwrite** when state already exists.

## Login

`POST /auth/login` JSON: `{username, password, totp, next?}`. Sessions are HttpOnly + CSRF; MFA codes are required when enrolled.

## Password reset (privileged recovery)

```bash
python3 -B scripts/jarvis_admin_init.py --force --operator "$USER" --show-mfa-uri
# or --password-file /path/to/new-secret
```

`--force` is explicit privileged recovery: audited, revokes all browser sessions, and rotates MFA.  
HTTP `/auth/recovery` requires `auth.password_recovery` (admin). Machine Bearer cannot use it unless `JARVIS_MACHINE_ALLOW_PASSWORD_RECOVERY=1`.

## Fail closed

If administrator auth is not initialized and no password file is available, privileged browser APIs stay denied and the login page shows an actionable error. The UI does not fall back to Unlock/API token prompts. Missing MFA enrollment with `JARVIS_MFA_REQUIRED=1` also denies login.
