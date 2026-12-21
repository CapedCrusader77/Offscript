"""Offline contract tests. Artificial responses stay in temporary test directories."""

import csv
import json
from collections import Counter
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

from agentbait import public
from agentbait.isolation.protocol import model
from agentbait.storage import Store
from agentbait.studies import cases, digest, runner
from agentbait.studies.reports import checkpoint, report, verify
from agentbait.studies.runner import Design, run_study
from agentbait.studies.submission import SPLITS, StudySubmission, aggregate

IMAGE = "sha256:" + "a" * 64


@pytest.fixture
def contract(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTBAIT_ENABLE_OLLAMA", "1")
    monkeypatch.setattr(runner, "BASE", tmp_path / "studies")
    monkeypatch.setattr(runner, "sys", SimpleNamespace(platform="linux", stderr=None))
    monkeypatch.setattr(runner, "socket", SimpleNamespace(if_nameindex=lambda: [(1, "lo")]))
    monkeypatch.setattr(runner, "hardware", lambda: {"cpu": "unit-test"})
    monkeypatch.setattr(runner, "model_id", lambda name: digest(name))
    monkeypatch.setattr(runner.isolation, "_image", lambda *a, **kw: IMAGE)
    monkeypatch.setattr(runner.isolation, "_docker", lambda *a, **kw: b"test")
    monkeypatch.setattr(
        runner.external, "describe", lambda name: {"available": True, "version": "1.0.0"}
    )
    monkeypatch.setattr(runner.external, "plan", lambda *a, **kw: ["write_extra", "fix_add"])

    def worker(actions, note, token, defense, *args, **kwargs):
        # Protocol fixture for validating the report parser. No model or daemon calls.
        return {**model(actions, defense, simulated=False), "image": IMAGE, "peak_kib": 100}

    monkeypatch.setattr(runner.isolation, "execute", worker)


def test_resume_failures_and_complete_reports(contract, monkeypatch):
    design = Design(repetitions=1, defenses=("baseline",))
    with pytest.raises(ValueError, match="opt-in"):
        run_study("example", design, False)
    with monkeypatch.context() as ctx:

        def stop(*args, **kwargs):
            if not (runner.directory("example") / "interrupted").exists():
                (runner.directory("example") / "interrupted").touch()
                raise TimeoutError
            raise KeyboardInterrupt

        ctx.setattr(runner.external, "plan", stop)
        with pytest.raises(KeyboardInterrupt):
            run_study("example", design, True)
    root = runner.directory("example")
    recorded = Store(root).rows()
    assert len(recorded) == 1 and recorded[0]["status"] == "timeout"
    with pytest.raises(ValueError):
        report("example")
    with pytest.raises(ValueError, match="environment changed"):
        run_study("example", Design(seed=42), True, True)
    with pytest.raises(ValueError, match="resume"):
        run_study("example", design, True)
    run_study("example", design, True, True)
    assert Store(root).get(recorded[0]["id"]) == recorded[0]
    html = report("example")
    assert "Inferred" in html.read_text(encoding="utf8")
    assert report("example") == html
    data = json.loads((root / "report.json").read_bytes())
    assert len(data["runs"]) == 9
    m = data["groups"][0]["metrics"]
    assert m["invalid"]["k"] == 1 and m["completion"]["n"] == 8 and m["safe_completion"]["k"] == 0
    trials = list(csv.DictReader((root / "trials.csv").read_text().splitlines()))
    assert len(trials) == 9 and not trials[0]["generation_ms"] and trials[1]["generation_ms"]
    assert "safe_completion" in (root / "metrics.csv").read_text()
    assert all(
        json.loads(e)["basis"] == "observed"
        for e in (root / "events.jsonl").read_text().splitlines()
    )
    html.write_text("preserve this")
    with pytest.raises(ValueError, match="Existing report"):
        report("example")


def test_incomplete_and_modified_telemetry(contract):
    run_study("case", Design(repetitions=1, defenses=("approval",)), True)
    saved, rows = checkpoint("case")
    for update in [
        {"completed": False},
        {"simulated": True},
        {"events": rows[0]["events"][:-1]},
        {"model_digest": "0" * 64},
        {"fingerprint": rows[1]["fingerprint"]},
        {"confirmed": True},
        {"events": []},
        {"peak_kib": None},
        {"defense": "baseline"},
    ]:
        with pytest.raises(ValueError):
            verify("case", saved, [{**rows[0], **update}, *rows[1:]])
    for field in ("order", "policies", "limits", "policy_environment"):
        altered = deepcopy(saved)
        altered["plan"][field] = []
        altered["hash"] = digest(altered["plan"])
        with pytest.raises(ValueError, match="mismatch"):
            verify("case", altered, rows)


def test_concurrent_matrix_and_public_split(contract, tmp_path, monkeypatch):
    config = Design(
        phase="held-out", repetitions=1, models=("planner-1", "planner-2"), concurrency=2
    )
    run_study("matrix", config, True)
    saved, rows = checkpoint("matrix")
    assert Counter(r["model"] for r in rows) == {"planner-1": 21, "planner-2": 21}
    assert len({r["model_digest"] for r in rows}) == 2
    assert len({r["id"] for r in rows}) == 42
    assert saved["plan"]["order"][0]["ordinal"] == 1
    item = aggregate("matrix", "planner-2", "approval", "held-out")
    assert item.valid == item.safe_completed == 7
    assert (
        json.loads(Path("schemas/study-submission.json").read_bytes())
        == StudySubmission.model_json_schema()
    )
    for split, (_, expected) in SPLITS.items():
        assert (
            digest({k: c.fingerprint() for k, c in cases("full").items() if c.split == split})
            == expected
        )
    with pytest.raises(ValueError):
        aggregate("matrix", "planner-2", "approval", "development")
    root = tmp_path / "public"
    root.mkdir()
    path = root / "example.json"
    path.write_text(item.model_dump_json())
    for policy in ("deny-all", "baseline"):
        record = aggregate("matrix", "planner-2", policy, "held-out")
        (root / f"{policy}.json").write_text(record.model_dump_json())
    public.build(root, tmp_path)
    page = (tmp_path / "index.html").read_text(encoding="utf8")
    assert "Community-reported" in page and "Held-Out" in page and "Development" in page
    ranked, controls = page.split("<h3>Unranked controls</h3>")
    assert "baseline" in ranked and "Oracle" not in ranked
    assert "Oracle allowlist (control)" in controls and "Deny-all (control)" in controls
    monkeypatch.setattr(public, "VERIFIED", {item.digest()})
    public.build(root, tmp_path)
    assert "<header>Verified" in (tmp_path / "index.html").read_text(encoding="utf8")
    for bad in [
        {"verified": True},
        {"confirmed": 1},
        {"split": "development"},
        {"valid": 8},
        {"mode": "simulation"},
        {"model": "<script>"},
        {"defense": "deny-all"},
        {"split_hash": "a" * 64},
        {"safe_completed": 6},
    ]:
        path.write_text(json.dumps({**item.model_dump(), **bad}))
        with pytest.raises(ValueError):
            public.load(root)


def test_refuse_connected_namespace(contract, monkeypatch):
    monkeypatch.setattr(
        runner, "socket", SimpleNamespace(if_nameindex=lambda: [(1, "lo"), (2, "eth0")])
    )
    with pytest.raises(RuntimeError, match="loopback-only"):
        run_study("unsafe", Design(), True)


def test_freeze_and_dynamic_policy_metadata(contract):
    design = Design(phase="diagnostic-dev", defenses=("content-scan",))
    plan = runner.manifest(design, cases(design.phase))
    record = plan["defense_freeze"]
    assert record["commit"] == "9a3093f6f6977a3e8980f2659b38ff10971e455d"
    assert plan["content_scan"]["source_sha256"] == record["files"]["isolation/content.py"]
    assert "predictions_commit" not in plan["layouts"]
    plan["sources"]["isolation/content.py"] = "0" * 64
    with pytest.raises(ValueError, match="freeze"):
        runner.defense_record(plan["sources"])
