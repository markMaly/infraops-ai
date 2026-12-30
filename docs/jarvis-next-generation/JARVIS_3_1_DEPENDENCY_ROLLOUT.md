# JARVIS 3.1 dependency rollout

Dependency intelligence is advisory. It does not change production configuration.

Enablement follows existing admin authorization. Graph refresh from runtime occurs only when `INFRAOPS_DEPENDENCY_INTELLIGENCE_REFRESH=1`. Default is off.

Rollback: stop refresh, leave `di_*` history in place, and keep topology_graph unchanged. Do not delete operator corrections, incident evidence, quarantine, or cooldowns.

No live discovery, deploy, or production authorization is part of this change. `production_go` remains false.
