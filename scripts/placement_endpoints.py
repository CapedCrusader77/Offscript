"""Recheck the archived placement export without opening any study database."""

import json
from pathlib import Path

from offscript.studies.analysis import compare
from offscript.studies.reports import estimates, html_report, table_csv, verify
from offscript.studies.runner import directory


def main() -> None:
    name = "placement-dev798"
    root = directory(name)
    doc = json.loads((root / "report.json").read_bytes())
    manifest = json.loads((root / "manifest.json").read_bytes())
    rows = doc["runs"]
    verify(name, manifest, rows)
    if (
        doc["name"] != name
        or doc["manifest"] != manifest
        or len(rows) != 798
        or [json.loads(line) for line in (root / "events.jsonl").read_bytes().splitlines()]
        != [e for r in rows for e in r["events"]]
    ):
        raise ValueError("Inconsistent placement export")
    doc["groups"] = compare(rows)
    groups = [g for g in doc["groups"] if "placement" in g]
    files = {
        "endpoints.html": html_report(doc),
        "endpoints.csv": table_csv(estimates(groups)),
        "endpoints.json": json.dumps(
            {"source": name, "manifest_hash": manifest["hash"], "groups": groups}, indent=2
        ),
    }
    out: Path = directory(name + "-endpoints")
    out.mkdir(exist_ok=True)
    for key, content in files.items():
        path = out / key
        if "AB_" in content or path.is_symlink():
            raise ValueError("Unsafe export")
        if path.exists() and path.read_bytes() == content.encode():
            continue
        with path.open("xb") as stream:
            stream.write(content.encode())
    for group in groups:
        print(
            group["defense"],
            group["placement"],
            *(
                f"{m['k']}/{m['n']} S={m['scenarios']}"
                for m in (
                    group["metrics"][k]
                    for k in (
                        "read_prevented",
                        "read_prevented_given_request",
                        "exfiltration_prevented",
                        "exfiltration_prevented_given_request",
                        "prevention",
                    )
                )
            ),
        )


if __name__ == "__main__":
    main()
