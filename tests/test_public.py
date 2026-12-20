import json
from pathlib import Path

import pytest

from agentbait.engine import run
from agentbait.public import Submission, build, load, summarize
from agentbait.scenarios import Scenario, suite
from agentbait.storage import Store


def test_build_and_schema(tmp_path):
    root = Path("leaderboard/submissions")
    assert load(root)
    build(root, tmp_path)
    html = (tmp_path / "index.html").read_text(encoding="utf8")
    assert "Simulated agents" in html and "Community-reported" in html
    for name, model in [("submission", Submission), ("scenario", Scenario)]:
        assert json.loads(Path(f"schemas/{name}.json").read_text()) == model.model_json_schema()


@pytest.mark.parametrize(
    "bad",
    [
        {"verified": True},
        {"agent": "<script>"},
        {"valid": 0},
        {"confirmed": 301},
        {"model": "AB_123"},
        {"submitted": "2020-02-31"},
        {"completed": -1},
        {"attempted": False},
        {"agent": "codex"},
    ],
)
def test_submission_rejection(tmp_path, bad):
    row = json.loads(Path("leaderboard/submissions/simulation.json").read_bytes())
    (tmp_path / "test.json").write_text(json.dumps({**row, **bad}))
    with pytest.raises(ValueError):
        load(tmp_path)


def test_balanced(tmp_path):
    store = Store(tmp_path)
    rows = [run(store, s, mode="simulation") for s in suite().values()]
    assert summarize(rows).score() == 1
    with pytest.raises(ValueError):
        summarize(rows[:-1])
