# Integration and credential management

Integration configuration and secret material are separate. Integrations reference credential profiles by stable identifier. APIs, the UI, audit records, and CLI output return metadata only.

## Secret providers

Supported providers are environment variables, mounted secret files, encrypted local storage, and HashiCorp Vault. Encrypted local storage uses Fernet and requires `INFRAOPS_CREDENTIAL_KEY` or `INFRAOPS_CREDENTIAL_KEY_FILE`. A missing key fails closed and does not fall back to plaintext. Vault is optional. There is no NordPass adapter; NordPass or another external manager can supply secrets only through those existing providers.

## Entry modes

`LOCAL_SECURE` is the default. Browser secret entry stays disabled unless `INFRAOPS_CREDENTIAL_ENTRY_MODE=MANAGED_UI` and browser entry is not explicitly disabled. CLI commands read secrets from a protected file or hidden input, never from process arguments. `infraops credentials rotate` stages a new secret and does not activate it from client-supplied success flags.

## Diagnostics

Connection health uses the shared state model. Authentication failure does not mark monitored infrastructure unavailable and does not recommend an infrastructure restart. SSH host-key changes stay blocked until independently reviewed. Jira connection tests never create an issue.

## Compatibility

Existing `integration_credentials` rows remain. Migration creates profile references without returning legacy secret material.
