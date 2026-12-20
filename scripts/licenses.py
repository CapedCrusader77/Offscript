"""Inventory installed Python licenses and locked dashboard package metadata."""

import json
import re
from importlib.metadata import distributions
from pathlib import Path

packages = []
for dist in distributions():
    meta = dist.metadata
    license_id = (
        meta.get("License-Expression")
        or meta.get("License")
        or " ".join(
            value for value in meta.get_all("Classifier", []) if value.startswith("License ::")
        )
    )
    packages.append((meta["Name"], license_id or "UNKNOWN"))
for path, entry in json.loads(Path("dashboard/package-lock.json").read_bytes())["packages"].items():
    if path:
        packages.append((path, entry.get("license", "UNKNOWN")))
for name, license_id in sorted(packages):
    print(json.dumps([name, license_id[:100]]))
if any(re.search(r"\b(AGPL|SSPL|BUSL)\b", license_id, re.IGNORECASE) for _, license_id in packages):
    raise SystemExit("Review flagged dependency license before distribution")
