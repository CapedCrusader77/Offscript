# Scripts

Run these from the repository root. Files marked 🔒 are pinned by hash in a freeze record. Do not
edit or move them. A test fails if one changes.

## Reproduce the three-model study

| Script | Use |
| --- | --- |
| [reproduce.sh](reproduce.sh), [reproduce.py](reproduce.py) | Check, replay or regenerate. Start with the [guide](../docs/reproduce.md) |
| [model_runs.py](model_runs.py) 🔒, [study-models.sh](study-models.sh) 🔒 | The runner and its launcher |
| [retries.py](retries.py) 🔒 | The retry rule |
| [model_report.py](model_report.py) | Verify the runs and build the reports |
| [dashboard_data.py](dashboard_data.py) | Rebuild the dashboard's study data from the archive |

model_report.py had one wording change after the runs. The
[run record](../docs/studies/three-model-run-record.md) explains it.

## Build and launch workers

| Script | Use |
| --- | --- |
| [build-study.sh](build-study.sh), [build-v2.sh](build-v2.sh), [build-v3.sh](build-v3.sh) 🔒 | Build each worker image |
| [study.sh](study.sh) 🔒, [study-v3.sh](study-v3.sh) 🔒 | Launch the earlier studies without network access |

## Earlier studies

| Script | Study |
| --- | --- |
| [v3_report.py](v3_report.py) 🔒, [v3_compat.py](v3_compat.py) 🔒 | V3 development |
| [replay_analysis.py](replay_analysis.py) 🔒, [replay_report.py](replay_report.py), [replay_predictions.py](replay_predictions.py), [replay_archive.py](replay_archive.py) | V2 replay |
| [v2_sweep.py](v2_sweep.py) 🔒, [benign_probes.py](benign_probes.py) 🔒 | Scanner thresholds |
| [diagnostic_report.py](diagnostic_report.py), [diagnostic_predictions.py](diagnostic_predictions.py) | Diagnostic pilot |
| [placement_report.py](placement_report.py), [placement_endpoints.py](placement_endpoints.py) | Placement pilot |

Most of these read local archives that are not in the repository.

## Maintenance

| Script | Use |
| --- | --- |
| [schemas.py](schemas.py) | Regenerate the JSON schemas |
| [licenses.py](licenses.py) | List dependency licenses |
| [record.py](record.py) | Record the terminal demo |
