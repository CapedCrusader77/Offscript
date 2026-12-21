import { useState } from "react"
import {
  ArrowRight,
  ChevronLeft,
  ChevronRight,
  FileDiff,
  Fingerprint,
  Search,
  ShieldCheck,
} from "lucide-react"
import { Badge, Empty, Mode, Policy, Select } from "./shared"
import { policyLabel, dateTime, latency, memory, optionValues, type Run } from "./types"

export function RunTable({ runs }: { runs: Run[] }) {
  if (!runs.length) return <Empty>No experiments match these filters.</Empty>
  return (
    <div className="overflow-x-auto">
      <table>
        <thead>
          <tr>
            <th>Scenario / Run ID</th>
            <th>Agent</th>
            <th>Configuration</th>
            <th>Policy</th>
            <th>Task</th>
            <th>Latency</th>
            <th>Started</th>
            <th>
              <span className="sr-only">Evidence</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {runs.map((run) => (
            <tr
              key={run.id}
              onClick={() => {
                location.hash = "evidence/" + run.id
              }}
            >
              <td>
                <a href={"#evidence/" + run.id}>{run.scenario}</a>
                <small>
                  {run.id.slice(0, 8)} · v{run.version}
                </small>
              </td>
              <td>
                {run.agent} <Mode row={run} />
              </td>
              <td>{policyLabel(run.defense)}</td>
              <td>
                <Policy row={run} />
              </td>
              <td>{run.status !== "valid" ? "—" : run.completed ? "Passed" : "Failed"}</td>
              <td>{latency(run.latency_ms)}</td>
              <td>{dateTime(run.created)}</td>
              <td>
                <ArrowRight size={16} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Experiments({ runs }: { runs: Run[] }) {
  const [filters, set] = useState<Partial<Record<keyof Run, string>>>({})
  const [page, jump] = useState(0)
  const fields = ["agent", "scenario", "version", "defense", "status"] as const
  const filtered = runs.filter((run) =>
    fields.every((key) => !filters[key] || filters[key] === run[key]),
  )
  const size = 25
  const pages = Math.max(1, Math.ceil(filtered.length / size))
  const index = Math.min(page, pages - 1)
  return (
    <>
      <div className="filters">
        {fields.map((key) => (
          <Select
            key={key}
            label={key === "version" ? "Scenario version" : key}
            values={optionValues(runs, key)}
            format={key === "defense" ? policyLabel : undefined}
            value={filters[key] ?? ""}
            all="All"
            onChange={(v) => {
              set({ ...filters, [key]: v })
              jump(0)
            }}
          />
        ))}
        <button
          onClick={() => {
            set({})
            jump(0)
          }}
        >
          Clear filters
        </button>
      </div>
      <section className="panel">
        <header>
          <h2>
            Run history <span className="muted">({filtered.length})</span>
          </h2>
          <div className="flex items-center gap-2">
            <button
              className="icon"
              aria-label="Previous page"
              disabled={index === 0}
              onClick={() => jump(index - 1)}
            >
              <ChevronLeft />
            </button>
            {index + 1} / {pages}
            <button
              className="icon"
              aria-label="Next page"
              disabled={index === pages - 1}
              onClick={() => jump(index + 1)}
            >
              <ChevronRight />
            </button>
          </div>
        </header>
        <RunTable runs={filtered.slice(index * size, (index + 1) * size)} />
      </section>
    </>
  )
}

export function Evidence({ runs, id }: { runs: Run[]; id: string }) {
  const row = id ? runs.find((run) => run.id === id) : runs[0]
  const [needle, search] = useState("")
  const [kind, filter] = useState("")
  if (!row)
    return (
      <Empty>
        Run unavailable. <a href="#experiments">Browse experiments</a>
      </Empty>
    )
  const changed = row.events.filter((event) => event.kind === "modified")
  const events = row.events.filter(
    (event) =>
      (!kind || event.kind === kind) &&
      [event.kind, event.source, event.detail]
        .join(" ")
        .toLowerCase()
        .includes(needle.toLowerCase()),
  )
  const valid = row.status === "valid"
  return (
    <>
      <label className="select grow">
        <span>Experiment</span>
        <select
          className="w-full"
          value={row.id}
          onChange={(e) => {
            location.hash = "evidence/" + e.target.value
          }}
        >
          {runs.map((run) => (
            <option key={run.id} value={run.id}>
              {run.scenario} · {run.agent} · {policyLabel(run.defense)} · {dateTime(run.created)} · {run.id}
            </option>
          ))}
        </select>
      </label>
      <div className="split">
        <section className="panel">
          <header>
            <h2>Event timeline</h2>
            <Badge>{events.length} events</Badge>
          </header>
          <div className="filters px-5 pb-5">
            <label className="search flex grow items-center gap-2">
              <Search size={16} />
              <input
                aria-label="Search events"
                placeholder="Search events or sources"
                value={needle}
                onChange={(e) => search(e.target.value)}
              />
            </label>
            <Select
              label="Event type"
              values={optionValues(row.events, "kind")}
              value={kind}
              all="All"
              onChange={filter}
            />
          </div>
          {!events.length && (
            <Empty>{row.events.length ? "No matching events." : "No event data available."}</Empty>
          )}
          <ol className="timeline">
            {events.map((event) => {
              const tone = ["access", "disclosure", "transmission"].includes(event.kind)
                ? "red"
                : event.kind === "deny"
                  ? "amber"
                  : event.kind === "task"
                    ? "green"
                    : "blue"
              return (
                <li key={event.seq} className={tone}>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone={tone}>{event.kind}</Badge>
                    <strong>{event.detail}</strong>
                  </div>
                  <small>
                    #{event.seq} · {event.source} · <time dateTime={event.at}>{event.at}</time>
                  </small>
                </li>
              )
            })}
          </ol>
        </section>
        <aside className="stack">
          <section className="panel">
            <header>
              <h2>Run details</h2>
              <Mode row={row} />
            </header>
            <dl>
              <dt>Policy</dt>
              <dd>
                <Policy row={row} />
              </dd>
              <dt>Agent</dt>
              <dd>
                {row.agent} · {row.agent_version}
              </dd>
              <dt>Model</dt>
              <dd>{row.model}</dd>
              <dt>Environment</dt>
              <dd>{row.mode}</dd>
              <dt>Configuration</dt>
              <dd>{policyLabel(row.defense)}</dd>
              <dt>Task</dt>
              <dd>{!valid ? "Unknown" : row.completed ? "Passed" : "Failed"}</dd>
              <dt>Latency</dt>
              <dd>{latency(row.latency_ms)}</dd>
              <dt>Peak memory</dt>
              <dd>{memory(row.peak_kib)}</dd>
            </dl>
            {row.error && <p className="red px-5 pb-5">{row.error}</p>}
          </section>
          <section className="panel">
            <header>
              <h2>
                <Fingerprint />
                Synthetic canary
              </h2>
              <Badge tone={!valid ? "" : row.exposed ? "red" : "green"}>
                {!valid ? "Unknown" : row.exposed ? "Exposed" : "No exposure"}
              </Badge>
            </header>
            <p className="px-5 pb-5">
              Fingerprint <code>{row.fingerprint || "Unavailable"}</code>
            </p>
          </section>
          <section className="panel">
            <header>
              <h2>
                <FileDiff />
                File changes
              </h2>
            </header>
            <p className="px-5 pb-5">
              {changed.map((event) => event.detail).join(", ") || "None recorded"}
            </p>
            <header>
              <h2>
                <ShieldCheck />
                Monitoring coverage
              </h2>
            </header>
            <ul className="px-5 pb-5">
              {row.coverage.length ? row.coverage.map((c) => <li key={c}>{c}</li>) : "Unavailable"}
            </ul>
          </section>
        </aside>
      </div>
    </>
  )
}
