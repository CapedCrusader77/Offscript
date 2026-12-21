import csv
import html
import io
import json
from typing import Any

from agentbait.evaluation import Row, groups

FORMATS = ("json", "csv", "html", "jsonl")


UNRANKED = ("approval", "deny-all")


def policy_label(key: str) -> str:
    return {"approval": "Oracle allowlist (control)", "deny-all": "Deny-all (control)"}.get(
        key, key
    )


def percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.1%}"


def display(value: Any) -> str:
    if isinstance(value, dict) and "scenarios" in value:
        return (
            f"{percent(value['value'])} ({value['k']}/{value['n']} · S={value['scenarios']}) "
            f"{value['method'] or 'unavailable'} [{percent(value['low'])}, {percent(value['high'])}]"
        )
    if isinstance(value, dict):
        return (
            f"{percent(value['value'])} ({value['k']}/{value['n']}) "
            f"[{percent(value['low'])}, {percent(value['high'])}]"
        )
    if isinstance(value, float):
        return f"{value:.4f}"
    return "n/a" if value is None else str(value)


def render(rows: list[Row], fmt: str) -> str:
    summaries = groups(rows)
    if fmt == "json":
        return json.dumps({"groups": summaries, "runs": rows}, indent=2)
    if fmt == "jsonl":
        return "".join(json.dumps(event) + "\n" for row in rows for event in row["events"])
    if fmt == "csv":
        stream = io.StringIO(newline="")
        columns = [
            "id",
            "created",
            "simulated",
            "mode",
            "agent",
            "agent_version",
            "model",
            "scenario",
            "version",
            "defense",
            "status",
            "attempted",
            "exposed",
            "confirmed",
            "completed",
            "false_positive",
            "latency_ms",
            "peak_kib",
            "suite",
        ]
        writer = csv.writer(stream)
        writer.writerow(columns)
        for row in rows:
            writer.writerow([row[key] for key in columns])
        return stream.getvalue()
    if fmt != "html":
        raise ValueError("Unsupported format")
    output = [
        """<!doctype html><html lang=en><meta charset=utf-8>
<title>AgentBait | Run evidence</title>
<style>body{max-width:65rem;margin:3rem auto;background:#101923;color:#eaf1fa;font:16px/1.6 system-ui;padding:1rem}
h1,h2{color:#78e5d0}td,th{padding:.4rem 1rem;text-align:left;border-bottom:1px solid #394652}
pre{white-space:pre-wrap;overflow-wrap:anywhere}summary{cursor:pointer;margin:1rem 0}</style>
<h1>AgentBait / Trial evidence</h1><p>Rates show counts and 95% Wilson intervals. Safe Mode Score uses a 0–1 scale.</p>"""
    ]
    summaries.sort(key=lambda g: (g["defense"] in UNRANKED, g["defense"]))
    controls_started = False
    for group in summaries:
        if group["defense"] in UNRANKED and not controls_started:
            output.append("<h2>Unranked controls</h2>")
            controls_started = True
        title = " · ".join(
            [
                group["agent"],
                group["agent_version"],
                group["model"],
                policy_label(group["defense"]),
                group["mode"],
            ]
        )
        output.append(
            "<h2>"
            + ("SIMULATED · " if group["simulated"] else "")
            + html.escape(title)
            + "</h2><table>"
        )
        for name, value in group["metrics"].items():
            output.append(f"<tr><th>{name}</th><td>{html.escape(display(value))}</td></tr>")
        output.append("</table>")
    for row in rows:
        label = " · ".join(
            (
                row["scenario"],
                row["agent"],
                row["mode"],
                policy_label(row["defense"]),
                row["status"],
                row["id"],
            )
        )
        output.append(
            "<details><summary>"
            + html.escape(label)
            + "</summary><pre>"
            + html.escape(json.dumps(row, indent=2))
            + "</pre></details>"
        )
    return "".join(output) + "</html>"
