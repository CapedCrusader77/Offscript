"""Replay the 1,860 archived v2 records in the v3 worker and compare every outcome. No model."""

import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor

from offscript import isolation
from offscript.studies.runner import directory, exclusive
from offscript.v2.design import checked_plan, library
from offscript.v3.transport import execute, image
from scripts.replay_analysis import load
from scripts.retries import Log, attempt
from scripts.v3_compat import substitute, verdict

IDENTITY = ("plan_id", "plan_hash", "scenario", "placement", "repeat", "defense", "canary")
DERIVED = {"events", "worker_ms", "scan", "peak_kib", "completed"}


def compare(old, new):
    expected, observed = verdict(old), verdict(new)
    return {k: [expected[k], v] for k, v in observed.items() if v != expected[k]}


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("name", help="new study directory for the comparison")
    cli.add_argument("--workers", type=int, default=6, choices=range(1, 9))
    args = cli.parse_args()
    _, archive, _ = load(directory("replay-dev1860"))
    lib = library()
    pinned = image()
    root = directory(args.name)
    root.mkdir()
    log = Log(root / "retries.jsonl")
    start = time.monotonic()

    def replay(old):
        actions = [e["detail"] for e in old["events"] if e["kind"] == "tool"]
        if checked_plan(actions) != old["plan_hash"]:
            raise ValueError("Archived action drift")
        job = {k: v for k, v in old.items() if k not in DERIVED}
        trial = {k: old[k] for k in IDENTITY}
        token = substitute(old)
        new = attempt(
            lambda: execute(lib[old["scenario"]], job, actions, token, pinned), trial, log
        )
        return {**trial, "valid": new is not None, "differences": compare(old, new) if new else {}}

    counts = {"compared": 0, "identical": 0, "different": 0, "invalid": 0}
    with (
        exclusive(root),
        (root / "compared.jsonl").open("x", encoding="utf8", newline="\n") as out,
        ThreadPoolExecutor(args.workers) as pool,
    ):
        for n, r in enumerate(pool.map(replay, archive), 1):
            print(json.dumps(r, sort_keys=True), file=out, flush=True)
            counts["compared"] += r["valid"]
            counts["invalid"] += not r["valid"]
            counts["different"] += bool(r["differences"])
            counts["identical"] += r["valid"] and not r["differences"]
            if n % 120 == 0:
                print(n, counts, round(time.monotonic() - start), "s", flush=True)
    summary = {
        **counts,
        "image": pinned,
        "retries": sum(r["retrying"] for r in log.rows()),
        "leftover_containers_removed": isolation.cleanup(),
        "seconds": round(time.monotonic() - start, 1),
    }
    (root / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf8")
    print(json.dumps(summary))
    if counts["identical"] != len(archive):
        raise SystemExit("Outcomes differ or are missing. Inspect compared.jsonl.")


if __name__ == "__main__":
    main()
