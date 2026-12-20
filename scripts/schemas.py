import json
from pathlib import Path

from agentbait.public import Submission
from agentbait.scenarios import Scenario

root = Path("schemas")
root.mkdir(exist_ok=True)
for name, model in [("submission", Submission), ("scenario", Scenario)]:
    (root / f"{name}.json").write_text(
        json.dumps(model.model_json_schema(), indent=2) + "\n", encoding="utf8"
    )
