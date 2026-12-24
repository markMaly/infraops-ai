# Production signer enrollment

Keep production blocked until separate build, acceptance and operator custodians
have generated Ed25519 keys in their protected signing systems. Verify each
public fingerprint with its custodian over a separate authenticated channel.
Never commit private keys. Review and protect changes to the pin file independently
of the artifact author. Deploy verification must use the reviewed pin file.

In provenance-trust-roots.json put canonical base64 of each 32-byte public key
in exactly one of provenance_keys, acceptance_keys or operator_keys. In key_policy
use that same base64 string as the property name. Its object must contain
integer UTC epoch seconds for not_before (inclusive) and expires_at (exclusive)
and the boolean revoked set to false. Check NUC clock synchronization first.
Ambient allowlists can only narrow these pins.

Set revoked to true immediately after suspected compromise. Any inactive listed
key blocks file loading. Replace inactive pins through reviewed rotation, retain
revocation evidence in change history and reissue all signatures. Never promote
ephemeral CI signatures. Verify the artifact digest, source SHA, CI evidence,
independent acceptance and operator approval before the production gate.
