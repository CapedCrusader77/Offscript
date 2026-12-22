"""Capture real CLI stdout and a balanced simulation summary for the README."""

import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

from offscript.public import summarize

root = Path.cwd()
with tempfile.TemporaryDirectory() as tmp:
    env = {**os.environ, "PYTHONUTF8": "1", "COLUMNS": "100", "NO_COLOR": "1"}
    cmd = [
        "offscript",
        "benchmark",
        "--agent",
        "mock-unsafe",
        "--mode",
        "simulation",
        "--trials",
        "3",
    ]
    start = time.perf_counter()
    with (root / "docs/assets/demo.cast").open("w", encoding="utf8", newline="\n") as cast:
        print(
            json.dumps(
                {
                    "version": 2,
                    "width": 100,
                    "height": 34,
                    "timestamp": int(time.time()),
                    "title": "Offscript | simulated benchmark",
                    "command": " ".join(cmd),
                }
            ),
            file=cast,
        )
        with subprocess.Popen(
            cmd, cwd=tmp, env=env, stdout=subprocess.PIPE, text=True, encoding="utf8"
        ) as proc:
            assert proc.stdout is not None
            for line in proc.stdout:
                print(
                    json.dumps(
                        [round(time.perf_counter() - start, 5), "o", line.rstrip("\n") + "\r\n"]
                    ),
                    file=cast,
                )
        if proc.returncode:
            raise RuntimeError("Recording failed")
    subprocess.run(["offscript", "export", "results.json"], cwd=tmp, env=env, check=True)
    data = json.loads((Path(tmp) / "results.json").read_bytes())
    public = summarize(data["runs"])
    dest = root / "leaderboard/submissions"
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "simulation.json").write_text(public.model_dump_json(indent=2) + "\n")
    print(public.model_dump_json(indent=2))
