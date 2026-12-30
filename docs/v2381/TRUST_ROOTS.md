# Production signer enrollment

Production remains blocked until independent build-provenance, acceptance and
operator custodians enroll distinct Ed25519 public keys. No private key may be
created, copied, or stored in this repository or ordinary CI secrets. Generate
and retain each private key only in its custodian's approved HSM or equivalent
protected signing system. Verify each public-key fingerprint with its custodian
through a separate authenticated channel, and have an independent reviewer
approve the pin-file change.

## Public-key requirements

Export the Ed25519 public key as exactly 32 raw bytes and canonical standard
Base64 (not PEM text, hex, or URL-safe Base64). The resulting string must round
trip through the repository's strict Base64 decoder. Use each key in exactly
one role: `provenance_keys`, `acceptance_keys`, or `operator_keys`; keys may not
be reused across roles or custodians. Preserve the pinned GitHub OIDC issuer,
audience, and repository restrictions. Environment allowlists may only narrow
the checked-in pins; they cannot introduce roots.

For every key, `key_policy` must use the exact Base64 string as its property name
and include integer UTC epoch seconds for `not_before` (inclusive),
`expires_at` (exclusive), and `revoked: false`. Enrollment must use a bounded
validity period approved by the organization and confirm synchronized clocks on
CI and deployment hosts. The verifier rejects a missing policy, a key outside
its validity window, a revoked key, duplicate keys, and empty role lists.

## Enrollment and verification

1. The build custodian produces a CI artifact for the frozen source revision,
   including `build-003-release-evidence.json`,
   `trusted-release-provenance.json`, the tested image, SBOM and complete gate
   evidence. The image digest must come from the registry/build output, not a
   committed placeholder or a locally reconstructed value.
2. The independent acceptance custodian reviews the exact source revision,
   generated artifact digests, image digest, SBOM and required test results, then
   signs acceptance using the separate acceptance key. Do not copy the
   provenance signature or signer identity into acceptance.
3. Pin the three distinct public keys and validity policies in
   `provenance-trust-roots.json` through an independently reviewed change.
   Keep `production_go` false and retain the GitHub OIDC issuer, audience and
   repository values unchanged. Do not add environment-only trust roots.
4. Download the artifacts by run ID and verify both evidence layers against the
   same source SHA and actual image digest. Replace placeholders only in
   externally supplied evidence; never rewrite a historical signed artifact or
   manufacture evidence.

```sh
python3 -B scripts/build003_release_evidence.py verify \
  --evidence build-003-release-evidence.json \
  --expect-source-sha <40-hex-source-sha> \
  --expect-image-id sha256:<64-hex-ci-image-digest> \
  --require-complete-gates

python3 -B scripts/trusted_release_provenance.py verify \
  --provenance trusted-release-provenance.json \
  --acceptance independent-acceptance-evidence.json \
  --expect-source-sha <40-hex-source-sha> \
  --expect-git-tree-sha <40-hex-git-tree-sha> \
  --expect-image-id sha256:<64-hex-ci-image-digest> \
  --require-ci-identity \
  --require-complete-gates

# Run only at the protected, one-time operator authorization boundary. Supply
# the real signed approval, target, archive, workflow SHA, and trusted ledger.
python3 -B scripts/deploy_authorization.py check \
  --provenance trusted-release-provenance.json \
  --acceptance independent-acceptance-evidence.json \
  --expect-source-sha <40-hex-source-sha> \
  --expect-git-tree-sha <40-hex-git-tree-sha> \
  --expect-image-id sha256:<64-hex-ci-image-digest> \
  --operator-approval <signed-operator-approval.json> \
  --operator-go \
  --allow-production \
  --target <approved-target> \
  --archive <verified-image-archive> \
  --trusted-workflow-sha <40-hex-workflow-sha> \
  --ledger <protected-authorization-ledger> \
  --out deploy-authorization.json
```

The release and provenance verification commands are repeatable. The final
`deploy_authorization.py check` is a one-time authorization boundary: the
implementation consumes the signed approval in its ledger. Run it only when the
operator has authorized the exact source, image and target and all arguments
refer to protected, verified artifacts. This command does not deploy. An empty
trust role, failed signature, stale source/tree binding, missing CI identity,
incomplete gate, or digest mismatch is a release hold—not a reason to bypass
verification. Never promote ephemeral CI signatures.

## Rotation and revocation

For planned rotation, enroll and review the replacement public key before it is
used; keep the validity intervals disjoint or otherwise explicitly approved by
security policy. Reissue provenance, acceptance and operator authorization with
their respective custodians' keys, then remove the old pin through a separately
reviewed change. For suspected compromise, revoke the key immediately by setting
`revoked` to true and block release until replacement pins and all affected
signatures have been independently reviewed and reissued. Preserve revocation
and rotation evidence in change history. An expired or revoked listed key makes
the trust-root file invalid, so remove it only as part of the approved rotation.
