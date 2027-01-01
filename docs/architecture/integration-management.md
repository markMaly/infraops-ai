# Integration and credential management

Integration configuration and secret material are separate. Integrations reference credential profiles by stable identifier. APIs, the UI, audit records, and CLI output return metadata only.

## Secret providers

Supported providers are environment variables, mounted secret files, encrypted local storage, and HashiCorp Vault. Encrypted local storage uses Fernet and requires `INFRAOPS_CREDENTIAL_KEY` or `INFRAOPS_CREDENTIAL_KEY_FILE`. A missing key fails closed and does not fall back to plaintext. Vault is optional. NordPass is the preferred credential authority. Unattended runtime uses provisioned mounted secrets because official NordPass CLI operation is attended. See `docs/architecture/nordpass-credentials.md`.

## Entry modes

`LOCAL_SECURE` is the default. Browser secret entry stays disabled unless `INFRAOPS_CREDENTIAL_ENTRY_MODE=MANAGED_UI` and browser entry is not explicitly disabled. CLI commands read secrets from a protected file or hidden input, never from process arguments. `infraops credentials rotate` stages a new secret and does not activate it from client-supplied success flags.

The rotation HTTP endpoint rejects unrecognized fields and client-supplied probe evidence. Validation resolves the exact staged secret through the authorized provider, runs trusted read-only diagnostics against every authorized bound integration, and stores evidence bound to credential version, target identity, configuration revision, and validation timestamp. Activation requires fresh evidence, at least one validated target, and a transactional lock. Failure preserves the current active credential. Staging is not activation.

## Diagnostics

Connection health uses the shared state model. Authentication failure does not mark monitored infrastructure unavailable and does not recommend an infrastructure restart. SSH host-key changes stay blocked until independently reviewed. Jira connection tests never create an issue.

Diagnostics select the integration type and credential binding before any secret is read. SSH checks use TCP, the SSH handshake, enrolled host identity, and a read-only command. SSH credentials are never sent over HTTP. HTTP checks call an integration-specific authenticated endpoint and require identity evidence that an unauthenticated request cannot obtain. HTTP 200, a public health page, HTML, or a redirect is not authentication. Redirects are rejected, TLS certificates are verified, and an endpoint change increments the configuration revision so earlier rotation evidence cannot be reused. Private addresses remain valid when the operator enrolled that destination.

## Compatibility

Existing `integration_credentials` rows remain. Migration creates profile references without returning legacy secret material.
