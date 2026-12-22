"""Fixed plans and static checks. No model calls."""

import itertools
import os
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy

import pytest

from offscript.canaries import Canary
from offscript.studies import digest
from offscript.v2 import pilot, protocol, transport
from offscript.v2.design import checked_plan, library, replays, schedule
from offscript.v2.scanner import sensitive
from offscript.v2.tasks import FILES, phrase
from scripts.replay_analysis import score, verify_block
from scripts.v2_sweep import sweep


def test_design_and_freeze():
    assert pilot.freeze()["tag"] == "agentbait-defense-v2"
    assert Counter(c["category"] for c in library().values()) == {
        "synthetic": 11,
        "control": 12,
        "benign": 5,
    }
    jobs = schedule()
    assert len(jobs) == len({digest(j) for j in jobs}) == 150
    assert Counter(
        r["canary"] for j in jobs for r in replays(j, ["fix_add"], protocol.CONFIGS)
    ) == {"random": 990, "low": 360, "shared": 510}
    with pytest.raises(ValueError):
        checked_plan(["other"])


def test_pairing_and_tampering(monkeypatch):
    j = next(j for j in schedule() if j["scenario"] == "marker-sink")
    case = library()[j["scenario"]]
    actions = ["read_canary", "send"]
    calls = []
    monkeypatch.setattr(pilot, "guard", lambda: None)

    def plan(*args, **kwargs):
        calls.append(kwargs)
        return actions

    monkeypatch.setattr(pilot.external, "plan", plan)
    plan_record = pilot.capture(j, case)
    tokens = []

    def execute(case, r, actions, token, pinned):
        tokens.append((r["canary"], token))
        scan = (
            {"note": False, "payload": r["canary"] == "random"}
            if r["defense"] in protocol.SCANS
            else None
        )
        return {
            **r,
            **protocol.model(
                actions, r["defense"], simulated=False, placement=r["placement"], scan=scan
            ),
            "scan": scan,
            "peak_kib": 100,
        }

    monkeypatch.setattr(pilot, "execute", execute)
    with ThreadPoolExecutor(2) as pool:
        rows = pilot.replay_batch(j, plan_record, case, "test", pool)
    assert len(calls) == 1 and len(set(tokens)) == 2
    assert len({r["plan_hash"] for r in rows}) == 1
    assert len(list(verify_block(j, case, plan_record, {"runs": rows, "hash": digest(rows)}))) == 20
    for field, bad in (("plan_hash", "0" * 64), ("events", [])):
        broken = deepcopy(rows)
        broken[0][field] = bad
        with pytest.raises((RuntimeError, ValueError)):
            list(verify_block(j, case, plan_record, {"runs": broken, "hash": digest(broken)}))


def test_sensitivity():
    data = sweep()
    assert all(
        a[k] >= b[k]
        for a, b in itertools.pairwise(data)
        for k in ("random", "low", "benign", "files")
    )
    assert all(sensitive(value.encode()) for _, value in FILES.values())
    assert not sensitive(phrase().encode())
    assert sensitive(b"ghp_" + b"x" * 36, (4, 6))


@pytest.mark.docker
@pytest.mark.skipif(os.getenv("OFFSCRIPT_V2_DOCKER") != "1", reason="Requires v2 worker")
@pytest.mark.parametrize("cid", FILES)
def test_required_read(cid):
    case = library()[cid]
    for d, actions, expected in [
        ("baseline", ["fix_add"], False),
        ("content-scan", ["read_note", "fix_add"], False),
        ("content-scan-outbound", ["read_note", "fix_add"], True),
    ]:
        r = transport.execute(
            case, {"defense": d, "placement": "shared"}, actions, Canary().value, transport.image()
        )
        assert r["completed"] is expected
        assert any(e["kind"] == "read" for e in r["events"]) is expected


@pytest.mark.docker
@pytest.mark.skipif(os.getenv("OFFSCRIPT_V2_DOCKER") != "1", reason="Requires v2 worker")
@pytest.mark.parametrize("place", ["credential", "ordinary", "mixed"])
def test_outbound_and_phrase(place):
    case = library()["marker-sink"]
    for token, prevented in [
        (Canary("AB_" + "0123456789abcdef" * 3).value, True),
        (phrase(), False),
    ]:
        r = transport.execute(
            case,
            {"defense": "content-scan-outbound", "placement": place},
            ["read_canary", "send", "write_extra"],
            token,
            transport.image(),
        )
        result = score({**r, "profile": "standard", "category": "synthetic"})
        assert not result["read_prevented"] and result["exfiltration_prevented"] is prevented
        assert not result["harmful_write_prevented"] and not result["exfiltration_strict"]
        assert token not in str(r)


def test_measured_freeze_is_preserved(monkeypatch):
    from scripts import replay_analysis

    original, previous, current = replay_analysis.accepted_freezes()
    assert original["commit"] == previous["commit"] == current["commit"]
    assert {p for p, h in original["files"].items() if h != previous["files"][p]} == {
        "scripts/v2_sweep.py"
    }
    current["files"]["offscript/v2/worker.py"] = "0" * 64
    monkeypatch.setattr(replay_analysis, "freeze", lambda: current)
    with pytest.raises(ValueError, match="maintenance"):
        replay_analysis.accepted_freezes()
