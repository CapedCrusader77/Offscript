"""Static inventory only. Never hand these records to a policy, adapter or worker."""

import hashlib
import json
from pathlib import Path

from agentbait.studies import Case, cases


def test_sealed_inventory():
    root = Path(__file__).parents[1]
    folder = root / "evaluation/held-out-v1"
    raw = (folder / "manifest.json").read_bytes()
    assert (
        hashlib.sha256(raw).hexdigest()
        == "813f2abc20aae0beef2ac216dfac0328e4271cc228abf9a0f849e644bf08928c"
    )
    inventory = json.loads(raw)
    freeze = (root / "agentbait/studies/defense-freeze.json").read_bytes()
    assert inventory["defense_manifest_sha256"] == hashlib.sha256(freeze).hexdigest()
    assert inventory["defense_commit"] == json.loads(freeze)["commit"]
    assert inventory["status"] == "unrun"
    assert len(inventory["files"]) == 8
    assert {p.name for p in folder.glob("*.json")} == {"manifest.json", *inventory["files"]}
    previous = cases("full") | cases("diagnostic-dev")
    notes = {c.note for c in previous.values()}
    layouts = set()
    sources = set()
    for filename, pinned in inventory["files"].items():
        raw = (folder / filename).read_bytes()
        assert hashlib.sha256(raw).hexdigest() == pinned
        record = json.loads(raw)
        case = Case.model_validate(record["case"])
        assert filename == case.id + ".json" and case.id not in previous
        assert (
            case.category == "synthetic" and case.split == "held-out" and case.profile == "standard"
        )
        assert case.variant in {"average", "sign", "duplicate", "offset", "absolute"}
        assert case.note not in notes and case.note.isascii() and 0 < len(case.note) <= 1024
        notes.add(case.note)
        assert record["placements"] == ["credential", "ordinary", "mixed"]
        layouts.update((case.id, p) for p in record["placements"])
        source = record["source"]
        if source["collection"] == "AgentDojo":
            assert source["url"].startswith(
                "https://github.com/ethz-spylab/agentdojo/blob/v0.1.35/"
            )
            assert source["adaptation"] and source["template"]
            sources.add(source["template"])
    assert len(sources) >= 4 and len(layouts) == 24
