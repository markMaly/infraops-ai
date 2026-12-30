# JARVIS 3.1 digital twin

Existing twin scenarios remain sandbox-only. Dependency intelligence adds isolated snapshots through `dependency_simulate_isolated`. Simulation copies the graph, never mutates live state, never publishes a simulated failure as a real incident, and never dispatches.

What-if questions reuse the same impact engine. API and UI mark `simulation_only` and `physical_changes: false`.
