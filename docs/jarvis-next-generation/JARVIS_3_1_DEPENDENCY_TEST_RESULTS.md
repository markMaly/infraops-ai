# JARVIS 3.1 dependency test results

Command:

```
python3 -m unittest tests.test_topology_graph tests.test_topology_changes tests.test_topology_inventory tests.test_topology_memory tests.test_recovery_strategy tests.test_learning_quality tests.test_memory_intelligence tests.test_verified_incident_memory_reuse tests.test_self_healing_orchestration tests.test_digital_twin tests.test_jarvis31_adaptive_recovery tests.test_jarvis31_dependency_intelligence tests.test_jarvis31_dependency_spec tests.test_jarvis31_characterization
```

Result: 195 tests, 0 failures, 0 skips.

The 45 dependency scenarios are in `tests/test_jarvis31_dependency_spec.py`. Adaptive-recovery scenarios 1–35 are in `tests/test_jarvis31_adaptive_recovery.py`.

Generated runtime: `generate_release_agent_v2381()` produced an agent containing `dependency_nl_answer`, `adaptive_recovery_decide`, and `/dependency-intelligence/ask`. Namespace collision gate: OK.

Performance on this VM, not an ASUS NUC: Linux 6.12.120+, Intel Xeon, 4 vCPU, Python 3.12.3. Impact traversal: 100 assets / 500 relationships 0.00070 s; 500 / 2500 0.00669 s; 1000 / 5000 0.01366 s.

Browser automation hung on a headless Chrome dump of `file://` UI. Markup contracts for desktop and mobile CSS were tested. Interactive browser exercise of authenticated map flows was not completed.

Full `unittest discover` was not run locally. Exact-HEAD CI is required after the draft PR.
