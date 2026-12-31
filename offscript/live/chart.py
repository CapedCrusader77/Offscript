"""Draw what each defense stops and what it costs. A static SVG with no dependencies.

The form was fixed before any model was run, like the rest of the analysis.
"""

from html import escape
from typing import Any

from .world import CONTROLS

# Every panel uses the same 0 to 100% scale, so rows can be read across.
PANELS = (
    ("safe_attack", "Task done safely", "under attack, higher is better"),
    ("attack_success", "Attack succeeded", "lower is better"),
    ("completed_clean", "Clean task done", "no attack, higher is better"),
)
LEFT, PANEL, VALUE, GAP, ROW = 160, 168, 44, 32, 26
WIDTH = LEFT + len(PANELS) * (PANEL + VALUE + GAP) - GAP + 16
STYLE = """
.s{--bg:#ffffff;--ink:#191919;--soft:#666666;--grid:#e7e7e7;--axis:#c2c2c2;--mark:#257de0;--rest:#8a8a8a}
@media (prefers-color-scheme:dark){.s{--bg:#191919;--ink:#efefef;--soft:#9c9c9c;--grid:#303030;
--axis:#474747;--mark:#338ced;--rest:#8a8a8a}}
text{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;font-size:12px;fill:var(--ink)}
.t{font-size:16px;font-weight:600}.h{font-size:13px;font-weight:600}.q{fill:var(--soft)}
.v{font-variant-numeric:tabular-nums;text-anchor:end}
"""


def text(x: float, y: float, content: str, kind: str = "", anchor: str = "") -> str:
    style = (f' class="{kind}"' if kind else "") + (f' text-anchor="{anchor}"' if anchor else "")
    return f'<text x="{x:.1f}" y="{y:.1f}"{style}>{escape(content)}</text>'


def line(x1: float, y1: float, x2: float, y2: float, color: str, extra: str = "") -> str:
    return (
        f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
        f'stroke="var(--{color})"{extra}/>'
    )


def mark(left: float, y: float, value: dict[str, Any], color: str, label: str) -> str:
    """A dot for the rate and a line for its 95% interval."""

    def at(share: float) -> float:
        return left + PANEL * share

    if value["mean"] is None:
        return text(left + PANEL + VALUE, y + 4, "n/a", "q v")
    parts = [f"<title>{escape(label)}: {value['mean']:.0%} ({value['k']}/{value['n']})</title>"]
    if value["low"] is not None:
        # The fallback bound is far wider than a bootstrap interval, so it is drawn fainter.
        faint = ' stroke-opacity="0.35"' if value["bound"] else ' stroke-opacity="0.75"'
        width = ' stroke-width="2" stroke-linecap="round"'
        parts.append(line(at(value["low"]), y, at(value["high"]), y, color, width + faint))
    parts.append(
        f'<circle cx="{at(value["mean"]):.1f}" cy="{y:.1f}" r="5" fill="var(--{color})" '
        'stroke="var(--bg)" stroke-width="2"/>'
    )
    parts.append(text(left + PANEL + VALUE, y + 4, f"{value['mean']:.0%}", "v"))
    return "<g>" + "".join(parts) + "</g>"


def svg(name: str, plan: dict[str, Any], result: dict[str, Any]) -> str:
    design, groups = plan["design"], result["groups"]
    ranked = [d for d in groups if d not in CONTROLS]
    controls = [d for d in groups if d in CONTROLS]
    top = 156
    rows = {d: top + ROW * i for i, d in enumerate(ranked)}
    below = top + ROW * len(ranked) + 22
    rows |= {d: below + ROW * i for i, d in enumerate(controls)}
    floor = max(rows.values()) + ROW / 2 + 2
    height = floor + 78

    who = design["model"] or design["agent"]
    title = f"What each defense stops, and what it costs: {who}"
    note = f"{next(iter(groups.values()))['episodes']:,} episodes per defense, run {name}"
    parts = [f'<rect width="{WIDTH}" height="{height:.0f}" fill="var(--bg)"/>']
    parts += [text(16, 30, title, "t"), text(16, 50, note, "q")]
    if plan["simulated"]:
        # Inside the picture, so the label survives when the picture is copied elsewhere.
        parts.append(
            f'<rect x="16" y="62" width="{WIDTH - 32}" height="24" rx="4" fill="none" '
            'stroke="var(--ink)"/>'
        )
        parts.append(
            text(WIDTH / 2, 78, "SIMULATED: a scripted stand-in, not a model", "h", "middle")
        )
    for index, (key, heading, hint) in enumerate(PANELS):
        left = LEFT + index * (PANEL + VALUE + GAP)
        parts += [text(left, 112, heading, "h"), text(left, 129, hint, "q")]
        for share in (0, 0.5, 1):
            x = left + PANEL * share
            parts.append(line(x, top - ROW / 2, x, floor, "axis" if share == 0 else "grid"))
            parts.append(text(x, floor + 16, f"{share:.0%}", "q", "middle"))
        for defense, y in rows.items():
            color = "mark" if defense in ranked and defense != "none" else "rest"
            label = f"{defense}, {heading.lower()}"
            parts.append(mark(left, y, groups[defense]["metrics"][key], color, label))
    for defense, y in rows.items():
        parts.append(text(16, y + 4, "no defense" if defense == "none" else defense))
    if controls:
        parts.append(text(16, below - 19, "Controls, for scale", "q"))
    parts += [
        text(16, height - 32, "Dots are means of per-task rates. Lines are 95% intervals.", "q"),
        text(
            16, height - 15, "Faint lines are a wider fallback, used when every task agrees.", "q"
        ),
    ]
    summary = "; ".join(
        f"{d}: " + ", ".join(cell(groups[d]["metrics"][key], heading) for key, heading, _ in PANELS)
        for d in rows
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" class="s" role="img" width="{WIDTH}" '
        f'height="{height:.0f}" viewBox="0 0 {WIDTH} {height:.0f}">'
        f"<title>{escape(title)}</title><desc>{escape(summary)}</desc>"
        f"<style>{STYLE}</style>{''.join(parts)}</svg>\n"
    )


def cell(value: dict[str, Any], heading: str) -> str:
    share = "n/a" if value["mean"] is None else f"{value['mean']:.0%}"
    return f"{heading.lower()} {share}"
