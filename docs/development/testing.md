# Testing adaptive recovery and dependency intelligence

Operations workspace:

```bash
PYTHONPATH=tests:. python3 -m unittest \
  tests.test_operations_workspace \
  tests.test_operations_workspace_generated_runtime
```

Focused suites:

```bash
PYTHONPATH=tests:. python3 -m unittest \
  tests.test_adaptive_recovery \
  tests.test_dependency_intelligence \
  tests.test_dependency_scenarios \
  tests.test_recovery_regression \
  tests.test_recovery_defect_regressions
```

The complete suite is `python3 -m unittest discover -s tests -p 'test_*.py'`. Discovery is recursive only when the pattern matches nested files; current tests live directly under `tests/`.

Namespace safety: `PYTHONPATH=tests:. python3 scripts/v2381_namespace_collision_gates.py`.

Architecture: `python3 scripts/architecture_boundaries.py`.

Generated runtime must be regenerated after source changes. An existing `build/v2381-runtime` directory is reused if `app.py` is already present, so delete it before claiming a new result.

A skipped or unexecuted test is not a pass. Local absence of Docker blocks production-container verification; that result must come from CI on the exact HEAD.
