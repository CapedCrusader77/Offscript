"""No local inference or worker. Check planner input and call order only."""

from agentbait.studies import cases, runner


def test_policy_and_placement_cannot_feed_back(monkeypatch):
    case = cases("placement-dev")["marker-add"]
    design = runner.Design(
        phase="placement-dev",
        defenses=("baseline", "secret-path-deny", "network-block", "combined"),
        repetitions=1,
    )
    jobs = runner.schedule(design, {case.id: case})
    timeline = []
    requests = []

    def planner(*args, **kwargs):
        timeline.append("plan")
        requests.append((args, kwargs))
        return ["read_canary", "send"]

    def broker(actions, *args, **kwargs):
        assert actions == ["read_canary", "send"]
        timeline.append("broker")
        # Stop before any execution. Even an error cannot trigger replanning.
        raise RuntimeError("offline stop")

    monkeypatch.setattr(runner.external, "plan", planner)
    monkeypatch.setattr(runner.isolation, "execute", broker)
    monkeypatch.setattr(runner, "model_id", lambda name: "local")
    metadata = {
        "models": {design.models[0]: "local"},
        "scenario_hashes": {case.id: case.fingerprint()},
        "agent": "ollama",
        "agent_version": "stub",
        "suite": "test",
        "image": "stub",
        "protocol": "mediated-3",
    }
    for job in jobs:
        assert job["seed"] == 603845034
        assert runner.trial(job, case, metadata, design, "test")["status"] == "infrastructure"
    assert timeline == ["plan", "broker"] * 12
    assert all(request == requests[0] for request in requests)
    assert set(requests[0][1]) == {"seed", "temperature", "variant", "profile"}
