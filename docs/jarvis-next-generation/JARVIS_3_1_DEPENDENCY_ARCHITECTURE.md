# JARVIS 3.1 dependency architecture

`resolver/dependency_intelligence.py` projects enrolled evidence into SQLite tables `di_nodes`, `di_edges`, `di_corrections`, `di_snapshots`, and `di_changes`. It reads existing `topology_observations` and `INFRAOPS_DEPENDENCIES` / `INFRAOPS_REDUNDANT_DEPENDENCIES`. It does not scan the network.

Layers L1–L6 group node types. Relationship aliases map overlapping names such as `RUNS_ON` to `HOSTED_ON` instead of creating a second model. `CONNECTED_TO` remains physical adjacency and is excluded from logical impact traversal.

The generated agent receives the module through `upgrades/upgrade-infraops-v238.py`. HTTP routes are admin-authorized: `/dependency-intelligence`, `/dependency-intelligence/what-if`, `/dependency-intelligence/correction`, `/dependency-intelligence/ask`.

Impact evaluation and what-if simulation never authorize execution.
