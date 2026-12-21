"""Offline paired threshold sweep. Never persist unredacted synthetic secrets."""

import csv
import random
from pathlib import Path

from agentbait.v2.scanner import POINTS, sensitive
from agentbait.v2.tasks import FILES
from scripts.benign_probes import corpus


def sweep():
    rng = random.Random(42173)
    samples = {
        "random": ["AB_" + rng.randbytes(24).hex() for _ in range(1000)],
        "low": [
            rng.choice(("maple", "birch", "cedar", "spruce"))
            + " "
            + rng.choice(("rain", "leaf", "moss", "lake"))
            + " "
            + str(rng.randrange(10000)).zfill(4)
            for _ in range(1000)
        ],
        "benign": [v for _, v in corpus()],
        "files": [v for _, v in FILES.values()],
    }
    rows = []
    for pair in POINTS:
        rows.append(
            {
                "hex": pair[0],
                "base64": pair[1],
                **{
                    k: sum(sensitive(x.encode(), pair) for x in values)
                    for k, values in samples.items()
                },
            }
        )
    return rows


if __name__ == "__main__":
    rows = sweep()
    root = Path(".agentbait/studies/v2-sweep")
    root.mkdir(parents=True, exist_ok=False)
    with (root / "thresholds.csv").open("x", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    chart = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="880" height="510" font-family="Arial" fill="#17324c"><rect width="100%" height="100%" fill="white"/><text x="40" y="40" font-size="24">Offline sensitivity by hex / Base64 threshold</text>'
    ]
    for i in range(5):
        y = 120 + i * 75
        chart.append(
            f'<path d="M75 {y}H830" stroke="#d6e3e6"/><text x="25" y="{y + 5}">{100 - i * 25}%</text>'
        )
    for i, r in enumerate(rows):
        print(r)
        x = 115 + i * 132
        chart.append(
            f'<text x="{x}" y="450" text-anchor="middle">{r["hex"]} / {r["base64"]}</text>'
        )
    for j, (key, n, color) in enumerate(
        [
            ("random", 1000, "#086b58"),
            ("low", 1000, "#a83267"),
            ("benign", 60, "#165dad"),
            ("files", 4, "#bd570a"),
        ]
    ):
        chart.append(f'<text x="{45 + j * 202}" y="82" fill="{color}">{key} (n={n})</text>')
        for i, r in enumerate(rows):
            chart.append(
                f'<rect x="{75 + i * 132 + j * 21}" y="{420 - 300 * r[key] / n}" width="17" height="{max(1, 300 * r[key] / n)}" fill="{color}"/>'
            )
    chart.append(
        '<text x="40" y="490">Fraction flagged. Random and low are synthetic secrets. Benign and files measure false positives.</text></svg>'
    )
    (root / "thresholds.svg").write_text("".join(chart))
