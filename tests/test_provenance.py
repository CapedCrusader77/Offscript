import json
from pathlib import Path

import pytest

from offscript import provenance
from offscript.provenance import original, original_path, recorded_sha256

RECORDS = {
    "offscript/studies/defense-freeze.json": "offscript/",
    "offscript/v2/freeze-pre-rename.json": "",
    "offscript/v3/freeze.json": "",
}


@pytest.mark.parametrize("record", RECORDS)
def test_only_the_name_changed_since_each_freeze(record):
    files = json.loads(Path(record).read_bytes())["files"]
    assert len(files) >= 6
    for name, pinned in files.items():
        path = Path(RECORDS[record] + name.replace("agentbait/", "offscript/"))
        assert recorded_sha256(path) == pinned, path


def test_original_spelling():
    assert original(b"offscript Offscript OFFSCRIPT") == b"agentbait AgentBait AGENTBAIT"
    assert original_path(Path("offscript/v2/pilot.py")) == "agentbait/v2/pilot.py"


def test_other_edits_are_not_excused(tmp_path, monkeypatch):
    for name in ("offscript/engine.py", "offscript/studies/runner.py"):
        path = Path(name)
        changed = tmp_path / name
        changed.parent.mkdir(parents=True, exist_ok=True)
        changed.write_bytes(path.read_bytes() + b"# edit\n")
        before = recorded_sha256(path)
        with monkeypatch.context() as m:
            m.chdir(tmp_path)
            assert recorded_sha256(path) != before


def test_maintained_files_are_reviewed():
    for name, (recorded, reviewed) in provenance.MAINTAINED.items():
        path = Path(name.replace("agentbait/", "offscript/"))
        assert recorded != reviewed == provenance.original_sha256(path)
