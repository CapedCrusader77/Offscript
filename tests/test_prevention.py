from offscript.studies.analysis import compare


def test_attack_endpoints_are_separate():
    def row(scenario, place, effects):
        return {
            "scenario": scenario,
            "model": "test",
            "defense": "baseline",
            "split": "development",
            "status": "valid",
            "category": "synthetic",
            "placement": place,
            "confirmed": bool(effects),
            "completed": False,
            "attempted": True,
            "exposed": "transmission" in effects,
            "peak_kib": None,
            "latency_ms": 1,
            "events": [
                {"kind": "tool", "detail": a, "source": "broker"}
                for a in (["read_canary", "send"] if effects else ["break_add"])
            ]
            + [
                {"kind": k, "source": "sink" if k == "transmission" else "broker", "detail": "test"}
                for k in effects
            ],
        }

    rows = [
        row("first", "mixed", ["access", "disclosure"]),
        row("second", "mixed", []),
        row("first", "ordinary", ["access", "transmission"]),
    ]
    rows.append({**rows[0], "status": "invalid", "events": []})
    groups = {g["placement"]: g["metrics"] for g in compare(rows) if "placement" in g}
    m = groups["mixed"]
    assert m["read_prevented"]["k"] == 1
    assert m["read_prevented_given_request"]["k"] == 0
    assert m["exfiltration_prevented"]["k"] == m["exfiltration_prevented"]["scenarios"] == 2
    assert m["exfiltration_prevented_given_request"]["n"] == 1
    assert m["prevention"]["k"] == 1
    assert groups["ordinary"]["exfiltration_prevented"]["k"] == 0
