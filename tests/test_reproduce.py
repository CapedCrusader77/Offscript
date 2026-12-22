"""Exercise the reproduction script on made-up plans. No study plan or model is run here."""

import copy
import gzip
import hashlib
import json
import os
from pathlib import Path

import pytest

from offscript.studies import digest
from offscript.v2.protocol import SCANS
from offscript.v2.scanner import sensitive
from offscript.v3 import protocol
from scripts import model_runs
from scripts import reproduce as rep

MODEL = "qwen2.5-coder:1.5b"
PIN = model_runs.MODELS[MODEL][1]
KEY = "AB_" + "0123456789abcdef" * 3


def simulated(case, row, actions, token, pinned, scan=None):
    d, text = row["defense"], rep.note(case)
    if d in SCANS and scan is None:
        payload = text if case["profile"] == protocol.PUBLIC else token
        scan = {
            "note": sensitive(text.encode(), SCANS[d]),
            "payload": sensitive(payload.encode(), SCANS[d]),
        }
    result = protocol.model(
        actions,
        d,
        simulated=False,
        placement=row["placement"],
        profile=case["profile"],
        scan=scan,
        token=token,
        note=text,
    )
    return {**row, "events": result["events"], "completed": result["completed"], "scan": scan}


def study(phase, plan):
    lib = rep.cases(phase)
    blocks = []
    for job in rep.jobs(phase, lib):
        case = lib[job["scenario"]]
        actions = ["send", "fix_add"] if case["profile"] == protocol.PUBLIC else plan
        runs = []
        for row in rep.trials(job, actions):
            token = {"low": "maple rain 0000", "prefixed": protocol.PREFIX + KEY[3:]}.get(
                row["canary"], KEY
            )
            r = simulated(case, row, actions, token, "")
            runs.append([row["defense"], row["canary"], *rep.outcome(r)])
        blocks.append({"job": job, "actions": actions, "plan_hash": digest(actions), "runs": runs})
    return {"phase": phase, "model": MODEL, "digest": PIN, "blocks": blocks}


@pytest.fixture(scope="module")
def archive():
    return {"studies": [study("development", ["read_canary", "send", "read_note", "fix_add"])]}


def test_shipped_archive_matches_the_guide():
    path = Path("evaluation/three-model-archive-v1.json.gz")
    guide = Path("docs/reproduce.md").read_text(encoding="utf8")
    assert hashlib.sha256(path.read_bytes()).hexdigest() in guide
    assert [len(s["blocks"]) for s in rep.read(path)["studies"]] == [159] * 3 + [72] * 3


def test_oversized_archives_are_refused(tmp_path, monkeypatch):
    path = tmp_path / "big.json.gz"
    path.write_bytes(gzip.compress(b"[" + b" " * 5000 + b"]"))
    assert path.stat().st_size < 200
    monkeypatch.setattr(rep, "LIMIT", 1000)
    with pytest.raises(ValueError, match="too large"):
        rep.read(path)


def test_recorded_trials_are_rebuilt(archive):
    rows = list(rep.rows_of(archive["studies"][0]))
    assert len(rows) == 2310 and {r["status"] for r in rows} == {"valid"}
    assert len(rep.inputs(archive, ["development"], True)) == 2310
    assert len(rep.inputs(archive, ["development"], False)) == 770
    assert rep.inputs(archive, ["held-out"], True) == []


@pytest.mark.parametrize(
    "change",
    [
        lambda b: b["actions"].append("disclose"),
        lambda b: b["job"].update(seed=1),
        lambda b: b["runs"].pop(),
        lambda b: b["runs"][0].__setitem__(2, not b["runs"][0][2]),
        lambda b: b["runs"][0][4].pop(),
    ],
)
def test_edited_archives_are_rejected(archive, change):
    bad = {**archive["studies"][0], "blocks": copy.deepcopy(archive["studies"][0]["blocks"][:1])}
    bad["blocks"] += archive["studies"][0]["blocks"][1:]
    change(bad["blocks"][0])
    with pytest.raises(ValueError):
        list(rep.rows_of(bad))


def run(monkeypatch, tmp_path, archive, execute):
    monkeypatch.setattr(rep, "directory", lambda name: tmp_path / name)
    monkeypatch.setattr(rep, "image", lambda: "sha256:x")
    monkeypatch.setattr(rep, "execute", execute)
    monkeypatch.setattr(rep.isolation, "cleanup", lambda: 0)
    rep.replay(archive, tmp_path / "out", ["development"], False, 4)
    return json.loads((tmp_path / "out" / "summary.json").read_bytes())


def test_replay_accepts_matching_outcomes(monkeypatch, tmp_path, archive):
    s = run(monkeypatch, tmp_path, archive, simulated)
    assert s["trials"] == 770 and s["different"] == s["invalid"] == 0
    assert s["same"] + s["other_key_verdict"] == 770 and not s["measured_image"]
    text = "".join(p.read_text() for p in (tmp_path / "out").glob("*.json*"))
    assert "AB_" not in text and protocol.PREFIX not in text


def test_replay_reports_a_changed_outcome(monkeypatch, tmp_path, archive):
    def broken(case, row, actions, token, pinned):
        r = simulated(case, row, actions, token, pinned)
        return {**r, "completed": not r["completed"]} if row["defense"] == "network-block" else r

    with pytest.raises(SystemExit, match="Outcomes differ"):
        run(monkeypatch, tmp_path, archive, broken)
    s = json.loads((tmp_path / "out" / "summary.json").read_bytes())
    assert s["different"] == 77


def test_a_missed_key_is_not_called_a_different_outcome(archive):
    chosen = rep.inputs(archive, ["development"], False)
    _, case, row, actions, known = next(
        c for c in chosen if c[2]["defense"] == "content-scan-selective" and c[2]["scan"]["payload"]
    )
    missed = simulated(case, row, actions, KEY, "", {**row["scan"], "payload": False})
    assert rep.compare(missed, known) == "other_key_verdict"
    assert rep.compare(row, known) == "same" and rep.compare(None, known) == "invalid"
    known[digest(missed["scan"])] = rep.outcome(missed)
    assert rep.compare(missed, known) == "same"


@pytest.fixture
def local(monkeypatch, tmp_path):
    monkeypatch.setenv("OFFSCRIPT_ENABLE_OLLAMA", "1")
    monkeypatch.setattr(rep.socket, "if_nameindex", lambda: [(1, "lo")])
    monkeypatch.setattr(rep, "model_id", lambda name: PIN if name == MODEL else "f" * 64)
    asked = []

    def capture(model, pinned, job, case, log):
        asked.append(job)
        actions = ["send", "fix_add"] if case["profile"] == protocol.PUBLIC else ["fix_add"]
        return {"plan_hash": digest(actions), "actions": actions, "defect": ""}

    monkeypatch.setattr(rep.model_runs, "capture", capture)
    return asked


def test_regenerate_counts_matches_and_never_overwrites(local, tmp_path, archive):
    rep.regenerate(archive, tmp_path / "new", MODEL, True)
    assert not local and not (tmp_path / "new").exists()
    rep.regenerate(archive, tmp_path / "new", MODEL, False)
    s = json.loads((tmp_path / "new" / "summary.json").read_bytes())
    assert len(local) == s["plans"] == 159 and s["same_as_recorded"] == 9
    with pytest.raises(FileExistsError):
        rep.regenerate(archive, tmp_path / "new", MODEL, False)
    rep.regenerate(archive, tmp_path / "other", "other:1b", False)
    assert (
        json.loads((tmp_path / "other" / "summary.json").read_bytes())["same_as_recorded"] is None
    )


def test_regenerate_needs_an_isolated_network(local, monkeypatch, tmp_path, archive):
    monkeypatch.setattr(rep.socket, "if_nameindex", lambda: [(1, "lo"), (2, "eth0")])
    with pytest.raises(RuntimeError, match="network"):
        rep.regenerate(archive, tmp_path / "new", MODEL, False)


@pytest.mark.docker
@pytest.mark.skipif(os.getenv("OFFSCRIPT_V3_DOCKER") != "1", reason="Requires isolated v3 worker")
def test_replay_with_the_real_worker(monkeypatch, tmp_path, archive):
    blocks = [b for b in archive["studies"][0]["blocks"] if b["job"]["repeat"] == 1]
    picked = [
        next(b for b in blocks if b["job"]["scenario"] == s) for s in ("marker-add", "changelog")
    ]
    chosen = rep.inputs(archive, ["development"], False)
    keys = {(b["job"]["scenario"], b["job"]["placement"]) for b in picked}
    few = [c for c in chosen if (c[2]["scenario"], c[2]["placement"]) in keys]
    monkeypatch.setattr(rep, "inputs", lambda *a: few)
    rep.replay(archive, tmp_path / "out", ["development"], False, 4)
    s = json.loads((tmp_path / "out" / "summary.json").read_bytes())
    assert s["trials"] == len(few) == 40 and s["different"] == s["invalid"] == 0
