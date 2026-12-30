# JARVIS 3.1 test report

Focused command covering adaptive recovery, dependency intelligence, topology, memory, and self-healing regression:

195 tests, 0 failures, 0 skips.

Additional generated-runtime checks: namespace collision gate OK; generated agent compiles and contains the new symbols.

Skipped in a separate generated-runtime suite: 1 (`Net-SNMP required` in `tests.test_aud04_codex_generated_runtime`). That skip is not counted as a pass.

Not run locally: full CI `unittest discover`, Playwright jobs, isolated lab device scenarios.

UI: contract tests passed. Headless Chrome dump of the static UI hung and was stopped. Authenticated desktop/mobile interaction was not verified in a browser.
