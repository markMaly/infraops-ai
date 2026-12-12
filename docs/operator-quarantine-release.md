# Operator quarantine release

Offline reconciliation for interrupted recovery. This procedure never starts or
stops services, never replays claimed operations, and never provides an
unrestricted force-unlock.

## Forward enrollment note

Changing `dns-redundancy-v1` dependencies updates `contract_sha256`. After
upgrading, recompute the hash with `recovery_scenario("dns-redundancy-v1")` and
rotate every `INFRAOPS_FORWARD_RECOVERY_BINDINGS` entry before enabling forward
recovery again.

## Preconditions

1. Enable Emergency Stop and revoke distributed allow.
2. Mask and stop every enrolled writer unit listed in `/etc/infraops/reconciliation.json`
   (`agent`, `executor`, `watchdog`, `watchdog_timer`, `authority`).
3. Confirm each unit is masked, inactive, dead, and has an empty cgroup tree.
4. Independently confirm remote device commands have finished.
5. Keep a durable external evidence reference (for example a Jira issue key).

## Inventory

```bash
python -m resolver.reconciliation_cli inventory
```

The inventory lists unfinished executor ledgers and forward sequences that still
hold the global write quarantine. Forward rows include sequence ID and every
physical claim that must be named on release. Inventory now emits
release-ready objects (`dispatch`, `target`, `kind`) and still includes
`dispatch_id` as a compatibility alias.

## Single-target release

1. Close the exact executor transaction:

```bash
python -m resolver.reconciliation_cli close \
  --kind service \
  --dispatch <64-hex> \
  --state <inventory-state> \
  --updated <inventory-updated> \
  --evidence INFRA-123 \
  --remote-quiescence-reviewed
```

2. Release the matching agent reservation:

```bash
python -m resolver.reconciliation_cli release \
  --kind service \
  --dispatch <64-hex> \
  --target service:<alias> \
  --evidence INFRA-123 \
  --remote-quiescence-reviewed
```

Original claims, fencing tokens and history remain. Only the active quarantine
reservation is removed after both ledgers agree.

## Forward-sequence release

Use this only after abandoned-sequence reconciliation has classified the
sequence as `uncertain` with disposition `operator_review`.

1. Close every executor claim that exists for the sequence dispatches using
   `close` (same operator and evidence for each).
2. Release the forward gate with the exact claim set from inventory:

```bash
python -m resolver.reconciliation_cli release-forward \
  --sequence <64-hex> \
  --claims '[{"dispatch":"<64-hex>","target":"service:dns1","kind":"service"}]' \
  --evidence INFRA-123 \
  --remote-quiescence-reviewed
```

The claim list must match every `forward_step_tokens` row exactly. Missing or
extra claims are rejected. The sequence moves to `blocked`, which clears the
forward write quarantine. Tokens and history are preserved; previously claimed
operations are never authorized for replay.

## DNS recovery release

Use this only when offline DNS acceptance reports
`evidence=CONSISTENT_UNAUTHENTICATED` / `release_candidate=true` for the exact
role and dispatch. Orphaned fences and interrupted attempts remain blocked.

```bash
python -m resolver.reconciliation_cli release-dns \
  --role dns1 \
  --dispatch <64-hex> \
  --reason verified_consistent_unauthenticated \
  --evidence INFRA-123 \
  --remote-quiescence-reviewed
```

A durable `dns_operator_release` row is appended with fencing token, recovery
generation, verification digest, authority and evidence. History tables are
never deleted. The same dispatch cannot be reserved again.

## Safety rules

- Root interactive TTY is required.
- Typed confirmation must match the action and identity.
- Emergency Stop must remain asserted for the whole procedure.
- Ambiguous operations are never auto-released.
- Current service health is not treated as proof that a prior write succeeded.
