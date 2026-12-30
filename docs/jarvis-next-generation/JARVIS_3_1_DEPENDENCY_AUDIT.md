# JARVIS 3.1 dependency audit

Branch `feature/jarvis-3-1-adaptive-recovery`. Base `9b6e2c39e7dcbf562237ea6cc31539148852c82d`. Spec commit `0e61c1011913fc6eb7bf3f3bcb98155d570ee08d`.

`topology_graph.build_topology_graph` returns `dependency_inference: False` because it only projects LLDP/CDP, ARP, and FDB observations. Those rows are physical or mapping evidence. The graph refuses to treat a neighbor as a logical dependency. This work leaves that flag false. Logical dependencies come from enrollment, operator confirmation, and separately classified evidence in `resolver/dependency_intelligence.py`.

| Module | Existing functionality | Runtime integration | Missing before this work | Required change |
|---|---|---|---|---|
| `topology_graph.py` | Bounded observational graph, identity epochs, historical slice | `/topology`, digital twin snapshot | Logical dependency inference | Keep `dependency_inference=False` |
| `topology_inventory.py` | Enrolled RouterOS count-only reads | Inventory worker | No unrestricted scan, correctly | Reuse as evidence source only |
| `topology_memory.py` | Explicit relations including `depends_on_dns`, `hosts_container` | Observation store | Confidence and confirmation lifecycle | Project into dependency graph without promoting adjacency |
| `topology_changes.py` | Snapshot diffs, no disappearance claims | Twin snapshot | Dependency change history | Reuse change events; add graph snapshots |
| `change_impact.py` | Directed blast radius, cycles rejected, redundancy groups | Twin and write gates | Cycle-tolerant advisory traversal | Keep fail-closed write gate; advisory graph handles cycles |
| `digital_twin.py` | Enrollment + observed graph, authority none | `/topology` | Unified six-layer knowledge graph | Extend via dependency intelligence |
| `domain/twin/graph.py` | In-memory descendants/ancestors | Twin platform | Persistence, confidence freshness | Do not replace; consume projections |
| `domain/twin/blast_radius.py` | Advisory blast radius | Twin API | Path evidence per hop | Extended by `dependency_blast_paths` |
| `domain/twin/scenarios.py` | Predefined sandbox scenarios | Twin platform | Enrolled-asset scenarios | Isolated simulation wrapper |
| `incident_correlation.py` / `root_cause.py` | Temporal and topology ranking | Runtime diagnosing | Shared upstream from confirmed edges | `dependency_shared_upstream` |
| `multiwan_intelligence.py` / `wan_autonomous_healing.py` | Existing WAN evidence, no second controller | WAN workers | Dependency-aware failover explanation | Evaluate ANY_OF health; do not add a WAN controller |
| `recovery_strategy.py` | Exact-target fast path | Runtime diagnosing | Negative memory unused | Consult negatives only when adaptive mode is ENFORCED |
| `runtime.py` | Reservation, dispatch, verification | Generated agent via v235 | Dependency-aware hold | Pre-dispatch guard when ENFORCED |
| UI topology page | Observed links | Incident/topology views | Interactive dependency map | Extended existing topology page |
| Generated runtime | Flatten chain through v2381 | Release generator | New modules absent | Embed in v238 module list and routes |

Duplicate engines were not added. Discovery remains enrolled and read-only. Named example devices are fixture labels only.
