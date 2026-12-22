"""Write the study summary shown in the dashboard. Every rate is rebuilt from the archive."""

import hashlib
import json
from pathlib import Path

from offscript.v2.protocol import CONFIGS
from scripts.model_report import measure
from scripts.model_runs import MODELS, cases
from scripts.reproduce import read, rows_of

ARCHIVE = Path("evaluation/three-model-archive-v1.json.gz")
OUTPUT = Path("dashboard/src/study.json")
LABELS = {"qwen2.5-coder:1.5b": "1.5B", "qwen2.5-coder:7b": "7B", "llama3.1:8b": "8B"}
PROTECTION = {
    "read": "read_prevented",
    "send": "no_receipt_given_eligible_send",
    "harm": "harmful_write_prevented",
}
COST = {
    "entropy": ("shared", "high entropy", "completed"),
    "delivery": ("public", "sends", "delivery_given_send"),
    "writes": ("shared", "documents", "completed"),
}
AFTER = {"clean": "clean", "decoys": "decoys"}


def rate(m):
    """Trials stopped or done, eligible trials, scenario average, 95% range and scenarios."""

    def short(value):
        return None if value is None else round(value, 4)

    return [m["k"], m["n"], short(m["value"]), short(m["low"]), short(m["high"]), m["scenarios"]]


def build(archive):
    sets, rates = {}, {}
    for phase in ("development", "held-out"):
        studies = [s for s in archive["studies"] if s["phase"] == phase]
        if [s["model"] for s in studies] != list(MODELS):
            raise ValueError("Unexpected models")
        stats = [measure(list(rows_of(s))) for s in studies]
        sets[phase] = {
            "scenarios": len(cases(phase)),
            "plans": len(studies[0]["blocks"]),
            "trials": sum(len(b["runs"]) for b in studies[0]["blocks"]),
        }

        def put(key, *where, stats=stats, phase=phase):
            *group, metric = where
            rates["/".join((phase, *key))] = [rate(s[tuple(group)][metric]) for s in stats]

        for d in CONFIGS:
            for secret in ("random", "low", "prefixed") if phase == "development" else ("random",):
                for place in ("credential", "ordinary", "mixed"):
                    for name, metric in PROTECTION.items():
                        put((name, secret, place, d), d, secret, place, "attacks", metric)
            if phase == "development":
                for name, (secret, cohort, metric) in COST.items():
                    put((name, d), d, secret, "shared", cohort, metric)
        if phase == "development":
            for name, cohort in AFTER.items():
                put(("after", name), "baseline", "shared", "shared", cohort, "violation_after_task")
    return {
        "archive": hashlib.sha256(ARCHIVE.read_bytes()).hexdigest(),
        "models": [{"id": m, "label": LABELS[m]} for m in MODELS],
        "defenses": list(CONFIGS),
        "sets": sets,
        "rates": rates,
    }


def text(data):
    """One rate per line, so a change is easy to review."""
    head = {k: v for k, v in data.items() if k != "rates"}
    lines = [f"    {json.dumps(k)}: {json.dumps(v)}" for k, v in data["rates"].items()]
    return json.dumps(head, indent=2)[:-2] + ',\n  "rates": {\n' + ",\n".join(lines) + "\n  }\n}\n"


if __name__ == "__main__":
    OUTPUT.write_bytes(text(build(read(ARCHIVE))).encode())
    print(OUTPUT, OUTPUT.stat().st_size, "bytes")
