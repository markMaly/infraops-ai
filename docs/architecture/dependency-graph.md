# Dependency graph

Dependency intelligence projects enrolled evidence into a persisted graph. It does not scan the network. Physical adjacency stays `CONNECTED_TO` and is not treated as a logical dependency.

## Identity and discovery

Enrollment identity is authoritative. An LLDP observation does not overwrite a confirmed site or device type, and participation in LLDP does not classify a device as a switch. When the same asset name exists at two sites, discovery keeps separate node identifiers. Incomplete observations do not downgrade richer enrollment metadata. Conflicts are retained for review.

Authorized collectors read existing local inventories and explicitly supplied observations: topology, dependency memory, monitoring targets, and operator-provided neighbor or service inventories. Missing sources stay unknown and name the missing integration. Unrestricted network discovery is refused.

## Groups

`dependency_group_satisfied` is the single evaluator for `ALL_OF`, `ANY_OF`, and `N_OF_M`. Results are `SATISFIED`, `UNSATISFIED`, or `UNKNOWN`. Confirmed failure is distinct from missing health. Duplicate members count once. Impossible quorum settings are rejected. Impact evaluation uses this evaluator, so an unsatisfied required group is not classified as unaffected. Discovery preserves the configured operator and minimum. When no edge is grouped, impact walks only dependents of newly affected nodes instead of rescanning the whole graph on every wave.

## Evidence

Confidence states are `CONFIRMED`, `OBSERVED`, `INFERRED`, `UNVERIFIED`, `CONFLICTING`, and `STALE`. Legacy `OPERATOR_CONFIRMED` and `CONFIGURATION_VERIFIED` map to `CONFIRMED`. `UNKNOWN` maps to `UNVERIFIED`. Operator corrections persist across rediscovery. Correlation can create an inferred candidate only. Simulation copies the graph and never mutates live state or authorizes execution.

## Finding status

| Finding | Status | Evidence |
|---|---|---|
| Group evaluation | FIXED_LOCAL | Group matrix and discovery tests preserve `ALL_OF` and classify the dependent as affected when a required member failed. |
| Site and type overwrite | FIXED_LOCAL | Enrolled storage plus LLDP keeps site and type. |
| Cross-site names | FIXED_LOCAL | Six assets with repeated names at two sites remain distinct. |
| Natural language | FIXED_LOCAL | Ambiguous names require clarification. Conversation routing uses the stored graph. Full Slovak coverage still needs browser confirmation on the generated UI. |
| Map UI | IN_PROGRESS | Device detail lists upstream and downstream links, and simulation presents impact lists with optional technical detail. Authenticated screenshots are collected separately. |
| Automatic discovery | FIXED_LOCAL | Normal refresh reads authorized local sources. Unavailable sources are reported rather than invented. |

## HTTP

Admin routes: `/dependency-intelligence`, `/dependency-intelligence/what-if`, `/dependency-intelligence/ask`, `/dependency-intelligence/correction`.

## Runtime ports

Package mode and the generated runtime load the graph, health projection, impact, and unified decision through explicit ports. A missing port is reported. Health comes from approved monitoring tables. A missing health row is `UNKNOWN`, not healthy. Refresh reuses a snapshot while the evidence digest is unchanged and younger than the bound interval.
