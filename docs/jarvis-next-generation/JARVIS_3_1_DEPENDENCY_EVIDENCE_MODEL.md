# JARVIS 3.1 dependency evidence model

Canonical confidence states: `CONFIRMED`, `OBSERVED`, `INFERRED`, `UNVERIFIED`, `CONFLICTING`, `STALE`.

Legacy `OPERATOR_CONFIRMED` and `CONFIGURATION_VERIFIED` map to `CONFIRMED`. `UNKNOWN` maps to `UNVERIFIED`. Operator confirmations and rejections persist in `di_corrections` across rediscovery.

LLDP is stored as `CONNECTED_TO` with `OBSERVED` confidence. Simultaneous failure can create an `INFERRED` candidate only. Correlation is not promoted to a confirmed hard dependency. Freshness is source-specific; non-confirmed edges older than the configured window become `STALE`.

Group operators: `ALL_OF`, `ANY_OF`, `N_OF_M`. Configured redundancy is not treated as healthy without current samples.
