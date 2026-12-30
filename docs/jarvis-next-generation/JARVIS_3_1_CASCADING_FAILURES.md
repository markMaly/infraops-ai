# JARVIS 3.1 cascading failures

`dependency_cascade` classifies assets as `DIRECTLY_FAILED`, `DEPENDENCY_IMPACTED`, `DEGRADED`, `REDUNDANCY_LOST`, `AT_RISK`, `UNAFFECTED`, or `UNKNOWN`.

A verified alternative keeps a service from being marked failed. Missing monitoring coverage stays `UNKNOWN`. Switch, host, and NAS scenarios suppress redundant downstream remediation and do not claim power failure without power evidence. DNS failure is not reported as complete internet failure. Smart-home evaluation is read-only.

Shared upstream selection requires independent confirmed or observed edges. Correlation alone is insufficient.
