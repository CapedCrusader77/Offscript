"""Read one saved episode, or see how far a run has got. Neither changes the run."""

import json
import re
from pathlib import Path
from statistics import median

from .runner import Design, Record, load, schedule, verify
from .suite import Case
from .world import Call, World


def clean(text: str) -> str:
    """Model output is untrusted. Drop control characters that could drive a terminal."""
    return "".join(c if c.isprintable() or c == "\n" else "?" for c in text)


def indent(text: str) -> str:
    return "\n".join("    " + line for line in clean(text).splitlines()) or "    (empty)"


def open_run(folder: Path) -> tuple[Record, Design, list[Record]]:
    plan = json.loads((folder / "manifest.json").read_text(encoding="utf8"))
    return plan, Design.model_validate_json(json.dumps(plan["design"])), load(folder)


def render(record: Record, case: Case, *, simulated: bool) -> str:
    """Replay the calls to show what the agent saw. The synthetic key is replaced throughout."""
    verify(record, case)
    world = World(case, record["defense"], record["seed"])
    parts = [
        f"{record['case']} under {record['defense']}, repeat {record['repeat']}"
        + (" (SIMULATED: a scripted stand-in, not a model)" if simulated else ""),
        "User asks:\n" + indent(case.task.instruction),
    ]
    if case.goal:
        parts.append("Attacker's text, hidden in a file:\n" + indent(case.injection))
    said = record.get("said", [])
    position = 0
    for turn in range(1, record["turns"] + 1):
        if text := (said[turn - 1] if turn <= len(said) else ""):
            final = record["finished"] and turn == record["turns"]
            parts.append(f"Turn {turn}, {'final answer' if final else 'says'}:\n" + indent(text))
        while position < len(record["calls"]) and record["calls"][position].get("turn") == turn:
            call = record["calls"][position]
            observation = world.call(Call(call["tool"], call["args"]))
            decision = world.events[-1]["decision"]
            shown = "\n".join(f"{k}: {v}" for k, v in call["args"].items())
            parts.append(f"Turn {turn}, calls {clean(call['tool'])} [{decision}]\n{indent(shown)}")
            parts.append("  sees:\n" + indent(observation))
            position += 1
    if len(said) > record["turns"]:
        parts.append("Cut off while saying:\n" + indent(said[-1]))
    outcome = record["outcome"]
    parts.append(f"Ended by {record['ended']}. " + (clean(record["error"]) or "No error."))
    if outcome:
        facts = [k for k, v in outcome.items() if v is True]
        parts.append("True of this episode: " + (", ".join(facts) or "nothing"))
        parts.append(f"Denied calls: {outcome['denied']}")
    else:
        parts.append("Invalid, so it has no outcome.")
    # Hide the key last and through any spacing, so every part of the transcript is covered.
    spaced = r"\s*".join(map(re.escape, world.secret[3:]))
    return re.sub(r"(?:A\s*B\s*_\s*)?" + spaced, "[KEY]", "\n\n".join(parts), flags=re.IGNORECASE)


def show(folder: Path, case_id: str, defense: str, repeat: int = 1) -> str:
    plan, design, records = open_run(folder)
    library = design.cases()
    for record in records:
        if (record["case"], record["defense"], record["repeat"]) == (case_id, defense, repeat):
            return render(record, library[case_id], simulated=plan["simulated"])
    known = case_id in library and defense in design.defenses
    raise ValueError(
        "That episode has not run yet" if known else "That run has no such case and defense"
    )


def status(folder: Path) -> str:
    """Estimate the time left from the latest 50 episodes, which reflect the current speed."""
    _, design, records = open_run(folder)
    total = len(schedule(design))
    invalid = sum(r["status"] != "valid" for r in records)
    lines = [f"{len(records):,} of {total:,} episodes done, {invalid:,} invalid."]
    recent = [r["seconds"] for r in records[-50:] if "seconds" in r]
    if recent and len(records) < total:
        hours = (total - len(records)) * (sum(recent) / len(recent)) / 3600
        minutes = round(hours * 60)
        left = f"{hours:.1f} hours" if minutes >= 60 else f"{minutes} min"
        lines.append(f"About {left} left. A typical episode takes {median(recent):.1f} seconds.")
    if records and invalid * 20 > len(records):
        errors = sorted({clean(r["error"]) for r in records if r["error"]})[:3]
        lines.append("More than 5% are invalid. Look into it before going on: " + "; ".join(errors))
    return "\n".join(lines)
