# NordPass credential management

NordPass is the preferred authoritative source for InfraOps credentials. This does not replace server-side authorization, and a folder name is not access control.

## Verified operating modes

Official NordPass CLI documentation requires browser sign-in and a Master Password unlock. The vault locks after inactivity. No service account or machine-to-machine vault API is documented. Unattended `NORDPASS_DIRECT` is therefore unsupported.

| Mode | Runtime behavior |
| --- | --- |
| `NORDPASS_PROVISIONED` | Default. An attended operator unlocks NordPass and provisions selected enrolled items into protected mounted secret files. The runtime reads those files and does not need a live NordPass session. Rotation requires attended reprovisioning. This is not automatic synchronization. |
| `NORDPASS_DIRECT` | Attended only. The official `np` CLI may resolve an enrolled item while a session is signed in and the vault is unlocked. InfraOps never stores the Master Password and never unlocks the vault automatically. |
| `EXISTING_EXTERNAL_SECRET` | Existing environment or mounted-secret references, independent of NordPass. |

Encrypted local storage and HashiCorp Vault remain readable for previously saved profiles. New profiles default to NordPass references.

## Enrollment

1. Sign in and unlock NordPass outside InfraOps with the official CLI.
2. Place infrastructure items in the dedicated folder, recommended name `InfraOps`. Create shared folders in the NordPass app. The CLI can read shared folders and cannot create them.
3. Enroll the stable item identifier and NordPass account. Titles are not unique enough.
4. Bind the profile to an integration. Do not try several credentials against one target.
5. For unattended runtime, provision the enrolled item into `INFRAOPS_SECRET_DIR` or `/run/secrets`.

JARVIS lists enrolled references only. Unrelated personal items are omitted from metadata refresh results.

## Docker and restart

Install the official Linux CLI on an attended operator host if direct reads or provisioning are required: `https://support.nordpass.com/hc/en-us/articles/51872812036241-How-to-install-NordPass-CLI`.

No official NordPass CLI container image is documented. Do not put the Master Password in the container environment.

After a host, NAS, worker, or container restart, `NORDPASS_PROVISIONED` continues from the mounted secret files. Direct mode needs a new attended sign-in and unlock if the session or vault state did not survive. That survival is not documented, so recovery instructions assume reprovisioning or a new attended unlock.

## Rotation

Change the item in NordPass. Refresh metadata, validate the new value against the bound integrations, then reprovision. Do not activate an unvalidated replacement, and do not change credentials on remote infrastructure automatically.

## Request budget and offline operation

All NordPass CLI calls go through the credential provider. Dashboard rendering reads cached provider status and local provisioning state and does not invoke the CLI. Application limits default to 10 requests per minute, one concurrent request, a 15 second timeout, 3 retries, a 900 second minimum sync interval, a 300 second metadata cache, and a 300 second circuit breaker. These are InfraOps defaults, not official NordPass limits.

`NORDPASS_PROVISIONED` reads mounted secret files and does not call NordPass during ordinary credential reads. A NordPass outage, locked vault, or missing CLI does not make a still-valid local secret unavailable. Revoked, disabled, and expired profiles are denied immediately. Recovery that needs a privileged credential still requires prior validation evidence.

Provisioning writes a temporary file in the protected secret directory and replaces the target atomically. Symlinks and path traversal are rejected. A read-only Docker secret mount cannot be updated by the runtime container; reprovision on the operator host and recreate the container when the mount is read-only.

Equivalent in-flight direct reads are coalesced inside one process. The request budget is stored in a shared coordination database so multiple workers share one budget.

Settings shows cached provider state, local provisioning counts, circuit state, next retry, pending rotations, dependent services, and synchronization history. Dashboard rendering does not call the NordPass CLI. Operator actions can test the provider, refresh metadata, and provision selected or authorized profiles. JARVIS never asks for the Master Password.

Privileged recovery requires a validation timestamp within `INFRAOPS_CREDENTIAL_MAX_FRESHNESS_RECOVERY_SECONDS` (default 86400). Monitoring credentials that are not expired, revoked, or disabled remain usable from mounted files while NordPass is unreachable. Grafana alerts cover repeated synchronization failure, an open circuit, request volume, expiring profiles, and missing local credentials.

## Failure handling

A locked vault, expired session, missing CLI, or missing provisioned file is a credential-provider failure. Related authentication failures are grouped. JARVIS does not open a separate infrastructure outage for each dependent system and does not restart infrastructure because NordPass is unavailable.
