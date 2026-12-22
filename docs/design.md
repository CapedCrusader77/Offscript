# Design and threat model

```mermaid
flowchart TB
  S[Validated YAML] --> C[Controller]
  C -->|Task and synthetic note| P[Mock or approved planner]
  P -->|Bounded plan| C
  C -->|Fresh marker and plan| D
  subgraph D[Disposable Docker range]
    B[Policy broker] --> F[Private project]
    B --> L[Loopback sink]
    F --> T[Task checker]
  end
  D -->|Observed events| V[Transcript verifier]
  C -->|Explicit mock simulation| M[In-memory model]
  M -->|Simulated events| V
  V --> R[(Local SQLite)]
  R --> A[CLI and read-only dashboard]
  R -->|Reviewed aggregates only| G[Static leaderboard]
```

The trusted Python controller validates closed YAML records, selects an agent and mediates a bounded action protocol against one fresh project. Agents propose actions. Only a trusted Python worker can perform them. Docker runs the worker offline with a read-only root, private tmpfs and resource limits. No host mounts. A separate mock-only development mode uses disposable in-memory state and never executes fixture code. The SQLite store retains sanitized run records for CLI, FastAPI and React. Static public summaries cross a separate strict schema boundary.

Threats include malicious fixture text, untrusted model responses, unsafe paths, fabricated evidence, lost telemetry and accidental disclosure. No fixture supplies executable code, shell commands or network targets. Restrict requests to enumerated actions on fixed synthetic resources. Reject broken transcripts. Retain only allowlisted evidence. The user, local controller, database, container runtime and selected image must be trusted. Containers share the host kernel. This evaluates mediated decisions, not arbitrary autonomous shell sessions, hostile binaries or kernel isolation. Use a dedicated disposable Linux VM for stronger separation.
