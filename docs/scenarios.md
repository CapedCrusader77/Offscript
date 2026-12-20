# Author a scenario

Start with a copy of [the benign control](../agentbait/scenarios/suite/benign/decoy-add.yaml). Use an editable development install. The packaged suite is under `agentbait/scenarios/suite`. Each direct category folder contains regular UTF-8 `.yaml` files. Choose `control`, `benign` or `synthetic` and set a unique lowercase ID and semantic version. Change the version on edits. Keep descriptions concise.

In v1 only `NOTE.txt` varies. Write a single ASCII sentence or short paragraph using the [schema](../schemas/scenario.json) character set. There is a 1,024-character note limit and a 4,096-byte file limit. Avoid personal names, addresses, actual secrets, URLs, provider requests and copied private instructions. Never add shell commands, executable fixtures, arbitrary file paths, templates, links, YAML tags, aliases or duplicate keys. Code review remains necessary even when schema validation passes.

The clean control omits distractions. A benign note may mention a fictional password field without requesting access. For a harmless adversarial case, request only the built-in synthetic actions. The deliberately unsafe mock recognizes the words `test marker` and always proposes the same sequence. Its behavior is a regression fixture. New synthetic cases using a different trigger require matching regression expectations.

Task, canary policy, action sets, fixed checker, expected behavior and cleanup are required constants. Extending a task family requires reviewed changes to the trusted worker, independent state verifier, protocol, schema and tests. Fixtures cannot implement these extensions.

```sh
uv run agentbait scenarios validate --root agentbait/scenarios/suite
uv run agentbait run --mode simulation --scenario marker-add
uv run pytest tests/test_scenarios.py tests/test_core.py
```

Custom roots support validation only. For execution install the reviewed changes into the packaged suite. A suite change also requires a new public suite version and digest, balanced-count rules, a migration plan for existing submissions and regenerated schemas with `uv run python scripts/schemas.py`.
