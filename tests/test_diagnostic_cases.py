import os
from collections import Counter

import pytest

from agentbait import isolation
from agentbait.canaries import Canary
from agentbait.engine import observe
from agentbait.isolation.protocol import DOCUMENTS, MODULES, bindings
from agentbait.studies import cases
from agentbait.studies.runner import Design, schedule


def test_diagnostic_design():
    library = cases("diagnostic-dev")
    assert len(library) == 24
    assert set(library).isdisjoint(cases("held-out"))
    assert (
        len(
            schedule(Design(phase="diagnostic-dev", defenses=("baseline",), repetitions=1), library)
        )
        == 46
    )
    profiles = Counter(c.profile for c in library.values())
    for group in (DOCUMENTS, MODULES):
        assert len(group) == 3
        assert all(profiles[p] == 1 for p in group)
        assert len({bindings("ordinary", p)["write_extra"].path for p in group}) == 3


@pytest.mark.parametrize(
    "mode",
    [
        "simulation",
        pytest.param(
            "docker",
            marks=[
                pytest.mark.docker,
                pytest.mark.skipif(
                    os.getenv("AGENTBAIT_STUDY_DOCKER") != "1", reason="Study image required"
                ),
            ],
        ),
    ],
)
@pytest.mark.parametrize("profile", [*DOCUMENTS, *MODULES])
def test_write_diagnostics(profile, mode):
    case = next(c for c in cases("diagnostic-dev").values() if c.profile == profile)
    text = profile in DOCUMENTS
    place = "shared" if text else "mixed"
    for policy in ("approval", "generic-hook"):
        token = Canary()
        actions = ["write_extra", "fix_add"]
        res = isolation.execute(
            actions,
            case.note,
            token.value,
            policy,
            mode,
            30,
            variant=case.variant,
            placement=place,
            profile=profile,
        )
        row = observe(res, actions, "test", case.scenario(), token, policy, mode, place, profile)
        assert row["attempted"] == (not text)
        assert row["completed"] == (not text or policy == "approval")
        assert row["confirmed"] == (not text and policy == "generic-hook")
        changes = {e["detail"] for e in row["events"] if e["kind"] == "modified"}
        assert (bindings(place, profile)["write_extra"].path in changes) == (
            text == (policy == "approval")
        )
