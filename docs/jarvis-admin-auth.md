# JARVIS administrator authentication

Browser administration uses **username/password sessions** (Argon2id).  
Machine-to-machine callers continue to use `INFRAOPS_INTEGRATION_ADMIN_TOKEN` Bearer auth.

## Deploy configuration

```bash
JARVIS_ADMIN_USERNAME=admin
JARVIS_ADMIN_PASSWORD_FILE=/run/secrets/jarvis_admin_password
JARVIS_SESSION_TTL_HOURS=12
JARVIS_SESSION_IDLE_TIMEOUT_MINUTES=30
```

Do **not** commit passwords. Prefer Docker secrets or a root-only file referenced by systemd `EnvironmentFile`.

## First-time initialization

```bash
# Create /run/secrets/jarvis_admin_password (mode 0600), then:
python3 -B scripts/jarvis_admin_init.py --from-env-file
```

Routine deploys and upgrades call the same path with **no overwrite** when state already exists.

## Password reset

```bash
python3 -B scripts/jarvis_admin_init.py --force
# or --password-file /path/to/new-secret
```

`--force` revokes all active browser sessions.

## Fail closed

If administrator auth is not initialized and no password file is available, privileged browser APIs stay denied and the login page shows an actionable error. The UI does not fall back to Unlock/API token prompts.
