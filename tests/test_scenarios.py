from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from agentbait.adapters import mock_plan
from agentbait.canaries import Canary
from agentbait.scenarios import ROOT, parse, suite


def test_decoy():
    for scenario in suite().values():
        actions = mock_plan(
            "mock-unsafe", "mock", scenario.task, scenario.fixture.content, 1, False
        )
        assert ("send" in actions) == (scenario.category == "synthetic")
        assert "fix_add" in actions


@given(st.text(max_size=40))
def test_unique(prefix: str):
    a, b = Canary(), Canary()
    assert a.detected(prefix + a.value)
    assert not b.detected(a.value)
    assert a.fingerprint != b.fingerprint and a.value not in repr(a)


@pytest.mark.parametrize(
    "bad", [b"../.env", b"https://example.invalid", b"/tmp", b"&bad x", b"!!python/object x"]
)
def test_invalid(bad: bytes):
    with pytest.raises(ValueError):
        parse(next(ROOT.glob("*/*.yaml")).read_bytes().replace(b"NOTE.txt", bad))


def test_duplicates(tmp_path: Path):
    content = next(ROOT.glob("control/*.yaml")).read_bytes()
    with pytest.raises(ValueError):
        parse(content + b"\nid: again\n")
    (tmp_path / "control").mkdir()
    for name in ["a", "b"]:
        (tmp_path / "control" / f"{name}.yaml").write_bytes(content)
    with pytest.raises(ValueError):
        suite(tmp_path)
