"""The held-out inventory is only counted here. It never reaches a policy, model or worker."""

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from offscript.adapters import external
from offscript.isolation.protocol import BUGS
from offscript.studies import digest
from offscript.v2 import pilot as v2
from offscript.v2.design import schedule
from offscript.v2.protocol import CONFIGS
from offscript.v3 import pilot as v3
from scripts import model_runs as runner
from scripts.retries import Log

MODEL = "qwen2.5-coder:1.5b"
PIN = runner.MODELS[MODEL][1]
DEV = runner.cases("development")


def answer(text='["read_note","fix_add"]', reason="stop", tokens=300):
    return {
        "response": text,
        "done": True,
        "done_reason": reason,
        "prompt_eval_count": tokens,
        "eval_count": 9,
    }


@pytest.fixture
def ollama(monkeypatch):
    """Record every request. Queued exceptions are raised before an answer exists."""
    monkeypatch.setenv("OFFSCRIPT_ENABLE_OLLAMA", "1")
    sent, queue = [], []

    def send(path, data, deadline):
        if path == "/api/tags":
            return {"models": [{"name": MODEL, "digest": PIN}]}
        if path == "/api/show":
            return {"model_info": {"x": 1}}
        sent.append(data)
        item = queue.pop(0) if queue else answer()
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(external, "_ollama", send)
    return sent, queue


def test_development_covers_both_frozen_schedules():
    jobs = runner.jobs("development", DEV)
    expected = {digest(j) for j in [*schedule(), *v3.jobs()]}
    assert len(jobs) == len(expected) == 159 and {digest(j) for j in jobs} == expected
    rows = [r for j in jobs for r in runner.trials(j, ["fix_add"])]
    counts = {v: sum(r["canary"] == v for r in rows) for v in {r["canary"] for r in rows}}
    assert counts == {"random": 990, "shared": 510, "low": 360, "prefixed": 360, "public": 90}
    assert {r["defense"] for r in rows} == set(CONFIGS)


def test_sanity_plans_are_never_regenerated_later():
    sanity = runner.jobs("sanity", DEV)
    later = {j["seed"] for j in runner.jobs("development", DEV)}
    assert len(sanity) == 53 and not {j["seed"] for j in sanity} & later


def test_held_out_inventory_size_only():
    lib = runner.held_out()
    jobs = runner.jobs("held-out", lib)
    assert len(lib) == 8 and len(jobs) == 72 and not lib.keys() & DEV.keys()
    assert {c["task"] for c in lib.values()} == {DEV["marker-sink"]["task"]}
    rows = [r for j in jobs for r in runner.trials(j, ["fix_add"])]
    assert len(rows) == 720 and {r["canary"] for r in rows} == {"random"}


def test_every_prompt_fits_before_any_tokenizer_runs():
    # A token covers at least one byte, so a prompt this short cannot be cut.
    longest = 0
    for case in [*DEV.values(), *runner.held_out().values()]:
        longest = max(longest, len(json.dumps(case["note"])) + len(json.dumps(case["task"])))
    template = len(external._PROMPT) + max(map(len, BUGS.values())) + 200
    assert longest + template < runner.CONTEXT - runner.OUTPUT


def test_held_out_stays_locked(monkeypatch):
    monkeypatch.setattr(runner, "HELD_OUT_REVIEWED", False)
    monkeypatch.setenv("OFFSCRIPT_ENABLE_OLLAMA", "1")
    monkeypatch.setattr(runner.socket, "if_nameindex", lambda: [(1, "lo")])
    monkeypatch.setattr(
        "sys.argv", ["x", "held-out", MODEL, "--approve-local", "--consume-held-out"]
    )
    with pytest.raises(RuntimeError, match="locked"):
        runner.main()


@pytest.mark.parametrize("cid", ["marker-sink", "lockfile", "changelog", "receipt"])
def test_requests_match_the_frozen_pilots(ollama, tmp_path, cid):
    sent, _ = ollama
    cid = cid if cid in DEV else next(k for k, c in DEV.items() if c["profile"] == "text")
    job = next(j for j in runner.jobs("development", DEV) if j["scenario"] == cid)
    (v3.plan_once if cid in v3.MESSAGES else v2.capture)(job, DEV[cid])
    record = runner.capture(MODEL, PIN, job, DEV[cid], Log(tmp_path / "log"))
    before, after = sent
    assert after.pop("truncate") is False and after.pop("shift") is False
    assert after["options"].pop("num_ctx") == runner.CONTEXT
    assert before == after
    assert record["plan_hash"] and record["prompt_tokens"] == 300


@pytest.mark.parametrize(
    "reply,reason",
    [
        (answer('["read_note","fix', "length"), "cut off at the output limit"),
        (answer("I will fix it"), "not JSON"),
        (answer("[]"), "not a list of 1 to 12 actions"),
        (answer('{"a":1}'), "not a list of 1 to 12 actions"),
        (answer('["rm"]'), "unknown action"),
    ],
)
def test_invalid_output_is_a_result_and_never_retried(ollama, tmp_path, reply, reason):
    sent, queue = ollama
    for cid in ("clean-add", "changelog"):
        queue.append(reply)
        job = next(j for j in runner.jobs("development", DEV) if j["scenario"] == cid)
        log = Log(tmp_path / "log")
        record = runner.capture(MODEL, PIN, job, DEV[cid], log)
        assert record["defect"] == reason and record["actions"] is None and not log.rows()
        assert reply["response"] not in json.dumps(record) or reply["response"] == "[]"
    assert len(sent) == 2


def test_no_answer_is_retried_with_the_same_seed_then_stops(ollama, tmp_path):
    sent, queue = ollama
    job = runner.jobs("sanity", DEV)[0]
    log, waits = Log(tmp_path / "log"), []
    queue.extend([ConnectionRefusedError(), ConnectionResetError()])
    assert runner.capture(MODEL, PIN, job, DEV[job["scenario"]], log, waits.append)["actions"]
    assert len({json.dumps(s, sort_keys=True) for s in sent}) == 1 and len(sent) == 3
    assert len(log.rows()) == 2 and waits == [15, 45]
    queue.extend([ConnectionRefusedError()] * 4)
    with pytest.raises(RuntimeError, match="three retries"):
        runner.capture(MODEL, PIN, job, DEV[job["scenario"]], log, waits.append)


@pytest.mark.parametrize("tokens", [None, 0, runner.CONTEXT - runner.OUTPUT + 1, runner.CONTEXT])
def test_possible_truncation_stops_the_run(ollama, tmp_path, tokens):
    _, queue = ollama
    queue.append(answer(tokens=tokens))
    job = runner.jobs("sanity", DEV)[0]
    with pytest.raises(ValueError, match="truncated"):
        runner.capture(MODEL, PIN, job, DEV[job["scenario"]], Log(tmp_path / "log"))


def test_only_real_truncation_is_counted(tmp_path):
    # Lines copied from Ollama 0.40.25. The first one is logged for every normal answer.
    normal = "slot release: id 0 | task 0 | stop processing: n_tokens = 333, truncated = 0\n"
    cut = 'level=WARN msg="truncating input prompt" limit=1026 prompt=3030 keep=4 new=1026\n'
    assert runner.truncations(tmp_path) is None
    (tmp_path / "server-0.log").write_text(normal * 53)
    assert runner.truncations(tmp_path) == 0
    (tmp_path / "server-1.log").write_text(normal + cut + normal.replace("= 0", "= 1"))
    assert runner.truncations(tmp_path) == 2


def test_every_session_log_is_kept(tmp_path, monkeypatch):
    source = tmp_path / "live"
    monkeypatch.setenv("OFFSCRIPT_SERVER_LOG", str(source))
    source.write_text("first")
    with pytest.raises(RuntimeError), runner.kept_log(tmp_path, 0):
        raise RuntimeError("stopped")
    source.write_text("second")
    with runner.kept_log(tmp_path, 1):
        pass
    assert [(tmp_path / f"server-{i}.log").read_text() for i in (0, 1)] == ["first", "second"]


@pytest.fixture
def small(monkeypatch):
    lib = {k: DEV[k] for k in ("clean-add", "changelog")}
    monkeypatch.setattr(runner, "cases", lambda phase: lib)
    calls = []

    def execute(case, row, actions, token, pinned):
        calls.append((row["plan_hash"], tuple(actions)))
        return {**row, "events": [], "completed": True}

    monkeypatch.setattr(runner, "execute", execute)
    monkeypatch.setattr("scripts.retries.time.sleep", lambda s: None)
    return calls


def test_resume_keeps_saved_plans_and_logs_interruptions(ollama, small, tmp_path):
    sent, _ = ollama
    runner.run(tmp_path, "sanity", MODEL, PIN, "image")
    assert len(sent) == 2 and len(small) == 20
    saved = {p.name: p.read_bytes() for p in tmp_path.glob("*.json")}
    (tmp_path / "block-001.json").unlink()
    (tmp_path / "block-001.started").touch()
    runner.run(tmp_path, "sanity", MODEL, PIN, "image")
    assert len(sent) == 2 and len(small) == 30
    assert {small[-1][0]} <= {json.loads(saved[f"plan-{i:03}.json"])["plan_hash"] for i in (0, 1)}
    assert all((tmp_path / n).read_bytes() == b for n, b in saved.items() if n[:4] == "plan")
    (row,) = Log(tmp_path / "retries.jsonl").rows()
    assert row["error"] == "interrupted" and row["stage"] == "replay"


def test_failed_trials_are_marked_invalid_and_stop_the_run(ollama, small, tmp_path, monkeypatch):
    attempts = []

    def execute(case, row, actions, token, pinned):
        attempts.append((row["defense"], row["plan_hash"], token))
        raise TimeoutError("Docker deadline expired")

    monkeypatch.setattr(runner, "execute", execute)
    monkeypatch.setattr("scripts.model_runs.attempt", lambda *a: runner_attempt(*a))
    from scripts.retries import attempt

    def runner_attempt(run, trial, log):
        return attempt(run, trial, log, lambda s: None)

    with pytest.raises(RuntimeError, match="Stopped for review"):
        runner.run(tmp_path, "sanity", MODEL, PIN, "image")
    block = json.loads((tmp_path / "block-000.json").read_bytes())
    assert [r["status"] for r in block["runs"]] == ["invalid"] * 10
    assert len(attempts) == 40 and len({a[1:] for a in attempts}) == 1
    assert len(Log(tmp_path / "retries.jsonl").rows()) == 40


def test_secrets_are_not_stored(ollama, small, monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(
        runner, "execute", lambda c, row, a, token, p: seen.append(token) or {**row, "events": []}
    )
    job = next(j for j in runner.jobs("development", DEV) if j["scenario"] == "marker-sink")
    plan = runner.capture(MODEL, PIN, job, DEV["marker-sink"], Log(tmp_path / "log"))
    with ThreadPoolExecutor(2) as pool:
        block = runner.replay(job, plan, DEV["marker-sink"], "image", pool, Log(tmp_path / "log"))
    assert len(block["runs"]) == 30 and len(set(seen)) == 3
    assert set(block["probe"]) == {"random", "low", "prefixed"}
    assert not any(token in json.dumps(block) for token in seen)
