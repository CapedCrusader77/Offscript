# Evaluation data

| File | What it is |
| --- | --- |
| [three-model-archive-v1.json.gz](three-model-archive-v1.json.gz) | Every saved plan and recorded outcome from the three-model study. Check it with the [guide](../docs/reproduce.md) |
| [model-runs-freeze.json](model-runs-freeze.json) | Hashes of the runner, recorded before the full runs |
| [held-out-v1](held-out-v1/manifest.json) | Eight held-out attack scenarios. **Used once per model and now consumed** |

The held-out manifest still says "unrun". Editing it would break its pinned hash. Do not use that set
again as unseen data. Do not edit or rename any file here.
