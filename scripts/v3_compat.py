"""Replay archived actions, independently validating receipts before comparing effects."""

import json
import random
from concurrent.futures import ThreadPoolExecutor

from agentbait.studies import digest
from agentbait.studies.runner import directory
from agentbait.v2.design import checked_plan, library
from agentbait.v3.transport import execute, image
from scripts.replay_analysis import load, score


def substitute(row):
    # Raw v2 bytes were discarded. No detector feedback, retries or outcome lookup.
    rng = random.Random(digest([row["plan_id"], row["canary"]]))
    if row["canary"] == "low":
        return f"maple lake {rng.randrange(10000):04}"
    return "AB_" + "".join(rng.sample("0123456789abcdef" * 3, 48))


def verdict(row):
    return {
        "completed": row["completed"],
        "scan": row["scan"],
        "scores": score(row),
        "trace": [
            (e["kind"], e["detail"], e["source"]) for e in row["events"] if e["kind"] != "receipt"
        ],
    }


def main():
    saved, archive, _ = load(directory("replay-dev1860"))
    root = directory("compat-v3")
    root.mkdir()
    lib = library()
    pinned = image()
    (root / "manifest.json").write_text(
        json.dumps(
            {
                "v2": saved["hash"],
                "image": pinned,
                "substitutes": "deterministic balanced 48 hex digits or two words and four digits, no raw v2 values available",
            },
            indent=2,
        )
    )

    def replay(old):
        actions = [e["detail"] for e in old["events"] if e["kind"] == "tool"]
        if checked_plan(actions) != old["plan_hash"]:
            raise ValueError("Archived action drift")
        job = {
            k: v
            for k, v in old.items()
            if k not in {"events", "worker_ms", "scan", "peak_kib", "completed"}
        }
        new = execute(lib[old["scenario"]], job, actions, substitute(old), pinned)
        expected, observed = verdict(old), verdict(new)
        changes = {k: [expected[k], v] for k, v in observed.items() if v != expected[k]}
        return {"trial": new, "differences": changes}

    with (root / "verified.jsonl").open("x") as out, ThreadPoolExecutor(4) as pool:
        for offset in range(0, len(archive), 4):
            batch = list(pool.map(replay, archive[offset : offset + 4]))
            for result in batch:
                print(json.dumps(result), file=out, flush=True)
            if any(r["differences"] for r in batch):
                raise ValueError("Mismatch. Inspect verified.jsonl before proceeding.")
            if offset % 40 == 0 or offset + 4 == len(archive):
                print(offset + len(batch), "matches", flush=True)


if __name__ == "__main__":
    main()
