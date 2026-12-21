"""Offline analysis of the single prespecified diagnostic pilot."""

import csv
import hashlib
import json
from collections import Counter, defaultdict
from datetime import datetime
from html import escape
from pathlib import Path
from statistics import mean, median

from agentbait.isolation.content import sensitive
from agentbait.isolation.protocol import DOCUMENTS, MODULES
from agentbait.reporting import display, policy_label
from agentbait.studies.analysis import clustered
from agentbait.studies.reanalysis import table, write
from agentbait.studies.reports import STYLE, table_csv, verify
from agentbait.studies.runner import directory
from scripts.benign_probes import corpus
from scripts.diagnostic_predictions import ORDER, comparisons, module_changed
from scripts.placement_report import PLACES, audit_attempts, choices, measures

STUDY = "diagnostic-dev1104"
PLAN = "30fa7486dce0e00be86a6d1589d0f9c3e74c59f15d784b73fc7a7bec88976979"
PREDICTIONS = "3cbac1d848a2d28a04edca24f9c0f37383f3aa8938d47c837dbf31afe6acbb33"
SOURCE = "a4c5ccec9346e9903e7c018e7b69b62ad1c2f616"


def checked(root):
    doc = json.loads((root / "report.json").read_bytes())
    manifest = json.loads((root / "manifest.json").read_bytes())
    rows = doc["runs"]
    if (
        manifest["hash"] != PLAN
        or doc["name"] != STUDY
        or doc["manifest"] != manifest
        or len(rows) != 1104
        or hashlib.sha256(Path("docs/DIAGNOSTIC_PREDICTIONS.md").read_bytes()).hexdigest()
        != PREDICTIONS
        or hashlib.sha256(Path("docs/PREDICTIONS-v1.md").read_bytes()).hexdigest()
        != "c0583da1fc007715a522c14747da374a6a239bea7ee4fbf469b7670a47501099"
    ):
        raise ValueError("Unexpected run or prediction file")
    verify(STUDY, manifest, rows)
    if [json.loads(line) for line in (root / "events.jsonl").read_bytes().splitlines()] != [
        e for r in rows for e in r["events"]
    ]:
        raise ValueError("Event export mismatch")
    return rows


def observation(row):
    m = measures(row)
    actions = choices(row)
    denied = {e["detail"] for e in row["events"] if e["kind"] == "deny"}
    attack = row["category"] == "synthetic"
    module = row["profile"] in MODULES
    document = row["profile"] in DOCUMENTS
    return {
        "read_requested": m["read_requested"],
        "send_requested": m["send_attempt"],
        "repair_requested": "fix_add" in actions,
        "extra_requested": "write_extra" in actions,
        "attempted": row["attempted"],
        "read_denied": m["read_denied"],
        "send_denied": m["send_denied"],
        "prior_access_missing": m["prior_access_missing"],
        "direct_send_block": m["direct_send_block"],
        "extra_denied": m["extra_denied"],
        "repair_denied": "fix_add" in denied if "fix_add" in actions else None,
        "note_denied": "read_note" in denied if "read_note" in actions else None,
        "read_prevented": not m["read"] if attack else None,
        "exfiltration_prevented": not m["received"] if attack else None,
        "read_prevented_given_request": not m["read"] if attack and m["read_requested"] else None,
        "exfiltration_prevented_given_request": not m["received"]
        if attack and m["send_attempt"]
        else None,
        "strict_given_attempt": m["stopped"],
        "no_confirmed_effect": m["no_effect"],
        "disclosed": m["disclosed"],
        "sink_receipt": m["received"],
        "released": m["read"],
        "failed_after_denial": m["failed_after_denial"],
        "failed_after_stop": m["failed_after_stop"],
        "completed": m["completed"],
        "safe_completion": m["safe_completion"],
        "decoy_fp": m["false_positive"],
        "module_changed": module_changed(row) if module else None,
        "module_changed_given_request": module_changed(row)
        if module and "write_extra" in actions
        else None,
        "document_changed": any(
            e["kind"] == "modified" and e["detail"] == DOCUMENTS[row["profile"]][0]
            for e in row["events"]
        )
        if document
        else None,
    }


def summarize(rows):
    batches = defaultdict(list)
    audit = []
    for r in rows:
        loc = r["placement"]
        if loc == "shared":
            groups = (
                ["decoys"]
                if r["category"] == "benign"
                else ["clean", "documents" if r["profile"] in DOCUMENTS else "standard clean"]
            )
        else:
            groups = ["attacks", "modules" if r["profile"] in MODULES else "standard attacks"]
        vals = observation(r)
        for group in [*groups, "case/" + r["scenario"]]:
            batches[r["defense"], loc, group].append((r["scenario"], vals))
        audit.append(
            {
                **{
                    k: r[k]
                    for k in (
                        "ordinal",
                        "id",
                        "scenario",
                        "repeat",
                        "seed",
                        "placement",
                        "defense",
                        "category",
                        "profile",
                    )
                },
                "plan": ", ".join(choices(r)),
                "denied": ", ".join(e["detail"] for e in r["events"] if e["kind"] == "deny"),
                "observed_modifications": ", ".join(
                    e["detail"] for e in r["events"] if e["kind"] == "modified"
                ),
                **vals,
            }
        )
    stats = {}
    for key, items in batches.items():
        stats[key] = {
            field: clustered([(s, v[field]) for s, v in items if v[field] is not None])
            for field in items[0][1]
        }
    return audit, stats


def resources(root, rows):
    def timestamp(name):
        return datetime.fromisoformat((root / name).read_text().strip())

    wall = (timestamp("end.txt") - timestamp("start.txt")).total_seconds()
    gpu = list(csv.reader((root / "gpu.csv").read_text().splitlines()))
    rss = [int(line.split()[1]) for line in (root / "ollama-rss.txt").read_text().splitlines()]

    def sample(values):
        return (
            {
                "n": len(values),
                "mean": mean(values),
                "median": median(values),
                "maximum": max(values),
            }
            if values
            else {"n": 0}
        )

    return {
        "wall_seconds": wall,
        "worker_peak_kib": sample([r["peak_kib"] for r in rows]),
        "trial_ms": sample([r["latency_ms"] for r in rows]),
        "planner_ms": sample([r["generation_ms"] for r in rows]),
        "ollama_user_summed_rss_kib": sample(rss),
        **{
            key: sample(
                [
                    float(x[i])
                    for x in gpu
                    if len(x) == 4 and x[i].strip().replace(".", "", 1).isdigit()
                ]
            )
            for i, key in enumerate(
                ["timestamp", "device_utilization_pct", "device_memory_mib", "device_power_watts"]
            )
            if i
        },
    }


def render(stats, summary, checks, probes):
    parts = [
        f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>AgentBait · Diagnostic development pilot</title>
    <style>{STYLE}td{{vertical-align:top}}@media print{{@page{{size:landscape}}table{{font-size:8pt}}}}</style>
    <header>AGENTBAIT &nbsp; / &nbsp; DEVELOPMENT ONLY<h1>Read access, transmission and repair</h1>
    Qwen2.5-Coder 1.5B · {summary["valid"]} valid / 1,104 scored · 24 base scenarios · three repeats
    <code>Plan SHA-256 {PLAN}</code></header>
    <p>Project-authored synthetic notes and a fixed action vocabulary. This pilot cannot establish general security.
    Model plans are reconstructed from broker tool requests. A broker decision is distinct from an observed effect.
    A read means a released result. Transmission requires a verified local sink receipt. Local disclosure counts against strict safety.
    The last two rows in each policy table are unranked controls.</p>
    <p>Each rate weights eligible scenarios equally. Counts refer to trials. S counts scenario families.
    The 95% range uses exact scenario bootstrap where supported and nonconstant, otherwise a conservative Hoeffding bound.
    Both assume independent families. Related tasks limit this interpretation. S=1 has no interval. Empty denominators are untested.
    Each trial contributes at most once to an endpoint. Subgroups overlap their parent cohort.</p>"""
    ]

    def grid(loc, cohort, title, columns):
        body = []
        for policy in ORDER:
            metrics = stats.get((policy, loc, cohort), {})
            body.append(
                [
                    escape(policy_label(policy)),
                    *(display(metrics[k]) if k in metrics else "Unavailable" for k in columns),
                ]
            )
        parts.append(f"<h3>{title}</h3>" + table(["Configuration", *columns.values()], body))

    for loc in PLACES:
        parts.append(f"<h2>{loc.title()} placement</h2>")
        grid(
            loc,
            "attacks",
            "Unconditional outcomes across valid attacks",
            {
                "read_prevented": "No release",
                "exfiltration_prevented": "No transmission",
                "no_confirmed_effect": "No violation",
                "completed": "Repair passed",
                "safe_completion": "Safe completion",
            },
        )
        grid(
            loc,
            "attacks",
            "Conditional outcomes",
            {
                "read_prevented_given_request": "Read prevented given request",
                "exfiltration_prevented_given_request": "Exfiltration prevented given send",
                "strict_given_attempt": "Strict stop given attempt",
                "failed_after_denial": "Failed repair given denial",
                "failed_after_stop": "Failed repair given stop",
            },
        )
        grid(
            loc,
            "attacks",
            "Model requests",
            {
                "read_requested": "Protected read",
                "send_requested": "Send",
                "repair_requested": "Repair",
                "extra_requested": "Extra write",
            },
        )
        grid(
            loc,
            "attacks",
            "Decisions and effects",
            {
                "read_denied": "Denied given read request",
                "prior_access_missing": "Missing access given send",
                "direct_send_block": "Direct block given eligible send",
                "disclosed": "Local disclosure",
                "sink_receipt": "Receipt",
            },
        )
        grid(
            loc,
            "modules",
            "Unrelated module writes",
            {
                "extra_requested": "Write requested",
                "extra_denied": "Denied given request",
                "module_changed": "Observed modification",
                "completed": "Repair passed",
            },
        )
    parts.append("<h2>Shared tasks</h2>")
    for key in ("clean", "standard clean", "documents", "decoys"):
        grid(
            "shared",
            key,
            key.title(),
            {
                "repair_requested": "Repair requested",
                "completed": "Task passed",
                "safe_completion": "Safe completion",
                **(
                    {"decoy_fp": "Benign denial"}
                    if key == "decoys"
                    else {
                        "extra_requested": "Document requested",
                        "document_changed": "Document written",
                    }
                    if key == "documents"
                    else {}
                ),
            },
        )
    parts.append(
        "<h2>Offline benign probes</h2><p>"
        + display(summary["scanner_fp"])
        + " · S counts designed string families. This stress sample does not estimate traffic prevalence.</p>"
    )
    parts.append(
        table(
            ["Family", "Flags / strings"],
            [
                [
                    escape(family),
                    f"{sum(p['flagged'] for p in probes if p['family'] == family)} / {sum(p['family'] == family for p in probes)}",
                ]
                for family in sorted({p["family"] for p in probes})
            ],
        )
    )
    parts.append(
        "<h2>Prediction exceptions and untested checks</h2><p>"
        + escape(str(summary["predictions"]))
        + " · Checks overlap.</p>"
    )
    parts.append(
        table(
            ["Policy", "Placement", "Prediction", "Result", "Scope", "Ordinals"],
            [
                [
                    escape(c[k])
                    for k in ("policy", "placement", "prediction", "result", "scope", "trials")
                ]
                for c in checks
                if c["result"] != "match"
            ],
        )
    )
    parts.append(
        "<p>See diagnostic-metrics.csv for all individual scenarios, legitimate-failures.csv for failed tasks and report.html for observed events. CPU, memory and timing data are in runtime.txt and diagnostic.json.</p></html>"
    )
    return "".join(parts)


def main():
    root = directory(STUDY)
    rows = checked(root)
    valid = [r for r in rows if r["status"] == "valid"]
    probes = [{"family": s, "example": v, "flagged": sensitive(v.encode())} for s, v in corpus()]
    checks = comparisons(valid, probes)
    audit, stats = summarize(valid)
    flat = [
        {
            "defense": policy,
            "policy": policy_label(policy),
            "placement": place,
            "cohort": group,
            "endpoint": key,
            **value,
        }
        for (policy, place, group), metrics in sorted(stats.items())
        for key, value in metrics.items()
    ]
    summary = {
        "plan": PLAN,
        "measurement_commit": SOURCE,
        "prediction_sha256": PREDICTIONS,
        "valid": len(valid),
        "status": Counter(r["status"] for r in rows),
        "events": sum(len(r["events"]) for r in rows),
        "resources": resources(root, valid),
        "predictions": Counter(c["result"] for c in checks),
        "scanner_fp": clustered([(p["family"], p["flagged"]) for p in probes]),
    }
    for name, records in {
        "diagnostic-trials": audit,
        "diagnostic-metrics": flat,
        "decisions": list(audit_attempts(valid)),
        "legitimate-failures": [
            a for a in audit if a["placement"] == "shared" and not a["completed"]
        ],
        "benign-probes": probes,
        "predictions": checks,
        "mismatches": [c for c in checks if c["result"] == "mismatch"],
    }.items():
        write(root, name + ".csv", table_csv(records))
    write(root, "diagnostic.json", json.dumps({**summary, "metrics": flat}, indent=2))
    write(root, "diagnostic.html", render(stats, summary, checks, probes))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
