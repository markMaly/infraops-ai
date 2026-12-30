"""Run the original 14 scenarios with explicit isolated-only inputs."""
import argparse
import json
import tempfile
import time
from pathlib import Path

from resolver.bootstrap.integrated_e2e import build_integrated_e2e_runtime
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
from .runtime import IsolatedRuntime


def run(report, chromium=None):
    now = time.time()
    with tempfile.TemporaryDirectory() as temp:
        memory = SqliteMemoryStore(Path(temp) / "memory.sqlite")
        target = ("qnap_ts673a", "disk_used_percent")
        with build_integrated_e2e_runtime(memory_store=memory, capacity_target=target,
                                          runtime_type=IsolatedRuntime) as runtime:
            runtime.lab_report = report
            runtime.chromium = chromium
            runtime.predictive.intelligence.forecast_capacity_from_samples(
                asset_id=target[0], metric=target[1], threshold=90, now=now,
                samples=[[now - 300 * i, 80 - i * 0.1] for i in range(289)],
                evidence_ids=("fixture-disk-series",),
            )
            return [r.as_dict() for r in runtime.run_all(now=now)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lab-report", type=Path, required=True)
    parser.add_argument("--chromium")
    parser.add_argument("--output", type=Path, required=True)
    opts = parser.parse_args()
    rows = run(json.loads(opts.lab_report.read_text(encoding="utf-8")), opts.chromium)
    ok = [r["scenario_id"] for r in rows] == [str(i) for i in range(1, 15)] and all(
        r["status"] == "PASSED" and r["physical_writes"] is False
        and r["authority"] == "none" and r["invented_data"] is False for r in rows
    )
    result = dict(scope="isolated_replay", release_pass=False, production_go=False,
                  inputs="hermetic fixtures and supplied Docker lab evidence", scenarios=rows)
    opts.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for row in rows:
        print(row["scenario_id"], row["status"], row["detail"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
