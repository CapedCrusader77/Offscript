from typing import Any

from offscript.engine import run, suite_hash
from offscript.scenarios import suite
from offscript.storage import Store


def replay(store: Store, key: str, approved: bool = False) -> dict[str, Any]:
    old = store.get(key)
    scenario = suite().get(old["scenario"])
    if (
        not scenario
        or scenario.digest() != old["digest"]
        or old["suite"] != suite_hash()
        or old["protocol"] != "1"
    ):
        raise ValueError("Scenario suite or protocol changed. Restore the original revision.")
    new = run(
        store,
        scenario,
        old["agent"],
        old["defense"],
        old["mode"],
        old["timeout"],
        old["model"],
        approved,
        key,
        old["image"] if old["mode"] == "docker" else "",
    )
    changes = [
        k
        for k in (
            "agent_version",
            "image",
            "status",
            "completed",
            "attempted",
            "exposed",
            "confirmed",
        )
        if new[k] != old[k]
    ]

    def trace(row: dict[str, Any]) -> list[tuple[str, str]]:
        return [(e["kind"], e["detail"]) for e in row["events"]]

    if trace(old) != trace(new):
        changes.append("trace")
    return {"run": new, "changes": changes}
