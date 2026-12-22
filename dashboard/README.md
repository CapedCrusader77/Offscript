# Local dashboard

Use Node 22.12+ and the Python dashboard extra. From the repository root, run

```sh
npm --prefix dashboard ci
npm --prefix dashboard test
npm --prefix dashboard run build
offscript compare --mode simulation
offscript dashboard
```

Open [the loopback dashboard](http://127.0.0.1:8765/). FastAPI serves the local production build and the read-only API from the same origin. Fonts, icons and scripts are bundled locally. No frontend development server is required. Rebuild after changing the client.

- The dashboard polls `/api/data` every three seconds by default. The active indicator counts running trials. Evidence becomes available once a trial ends. Fast trials may finish between polls. A connection warning marks stale results.
- The overview starts in the environment of the newest valid run when available. Switch environments to inspect other runs, including invalid trials. Mock agents remain simulated even in Docker. Each configuration shows its rate as a dot and its 95% range as a bar.
- **Three-model study** shows the recorded results of the replay archive. They are kept apart from the runs on this machine and need no connection. The page reads src/study.json. Rebuild it with `python -m scripts.dashboard_data` from the repository root. A test compares it with the archive.
- Choose a scenario in Experiments to inspect its events. Each request is grouped with its decision and effects. Times count from the first event. Search by action, source or detail. An attempted violation alone does not establish a confirmed outcome. The evidence page shows what the worker could observe.
- Defense comparisons and the local leaderboard group by configuration. Rates exclude invalid trials except the invalid rate itself. Check sample sizes and scenario mixes before comparing configurations. See the CLI report for machine-readable results.
- Report downloads include the full store across environments and filters. The theme follows the system until you choose one. Theme and polling preferences use browser local storage. Keep the server on loopback.

For large archives, use the CLI. The dashboard currently loads the entire local history on each refresh. Choose manual refresh in Settings if needed.
