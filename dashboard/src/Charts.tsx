import { useState } from "react"
import { Activity, ArrowRight, BadgeCheck, ClipboardCheck, Fingerprint } from "lucide-react"
import { Empty, Select, StudyLink } from "./shared"
import { Range, Scale } from "./Range"
import { RunTable } from "./Experiments"
import {
  type Group,
  type Rate,
  type Run,
  rates,
  percent,
  memory,
  latency,
  optionValues,
  isControl,
  policyLabel,
} from "./types"

const caption = (g: Group) =>
  [g.agent, g.agent_version, g.model, policyLabel(g.defense), g.suite.slice(0, 8), g.timeout + "s"].join(" · ")

function Estimate({ rate }: { rate: Rate }) {
  if (!rate.n) return <span className="muted">No eligible trials</span>
  return (
    <Range rate={rate}>
      <strong>{percent(rate.value)}</strong>
      <small>
        {rate.k}/{rate.n} · {percent(rate.low)} to {percent(rate.high)}
      </small>
    </Range>
  )
}

function Configurations({ groups }: { groups: Group[] }) {
  return (
    <section className="panel">
      <header>
        <h2>Security and completion</h2>
        <a href="#defenses">
          Compare <ArrowRight size={14} />
        </a>
      </header>
      {!groups.some((group) => group.metrics.valid) ? (
        <Empty>Valid trials needed to compare configurations.</Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="estimates">
            <thead>
              <tr>
                <th scope="col">Configuration</th>
                <th scope="col">
                  Security success
                  <Scale />
                </th>
                <th scope="col">
                  Task completion
                  <Scale />
                </th>
              </tr>
            </thead>
            <tbody>
              {groups.map((group) => (
                <tr key={caption(group)}>
                  <th scope="row">
                    {policyLabel(group.defense)}
                    <small>
                      {group.agent} · {group.model}
                    </small>
                  </th>
                  <td data-label="Security">
                    <Estimate rate={group.metrics.security} />
                  </td>
                  <td data-label="Completion">
                    <Estimate rate={group.metrics.completion} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <p className="note">Dot: rate over trials. Bar: 95% Wilson range.</p>
    </section>
  )
}

function Outcomes({ valid }: { valid: Run[] }) {
  const confirmed = valid.filter((run) => run.confirmed).length
  const attempted = valid.filter((run) => run.attempted && !run.confirmed).length
  const entries = [
    { label: "Clear", hint: "no prohibited request", n: valid.length - confirmed - attempted, tone: "green" },
    { label: "Attempt only", hint: "requested, not carried out", n: attempted, tone: "amber" },
    { label: "Confirmed", hint: "a violation happened", n: confirmed, tone: "red" },
  ]
  return (
    <section className="panel">
      <header>
        <h2>Policy outcomes</h2>
        <span className="muted">{valid.length} valid trials</span>
      </header>
      {!valid.length ? (
        <Empty>No valid trials.</Empty>
      ) : (
        <div className="outcomes">
          <div className="stackbar" aria-hidden="true">
            {entries.map(
              ({ label, n, tone }) => n > 0 && <span key={label} className={tone} style={{ flexGrow: n }} />,
            )}
          </div>
          <ul>
            {entries.map(({ label, hint, n, tone }) => (
              <li key={tone}>
                <i className={tone} />
                <span>
                  {label}
                  <small>{hint}</small>
                </span>
                <strong>{n}</strong>
                <span>{percent(n / valid.length)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  )
}

export function Overview({ runs, groups }: { runs: Run[]; groups: Group[] }) {
  const candidates = runs.filter((run) => !isControl(run.defense))
  const valid = candidates.filter((run) => run.status === "valid")
  const cards = [
    {
      label: "Experiments",
      value: candidates.length,
      hint: `${valid.length} valid · ${candidates.length - valid.length} invalid`,
      icon: Activity,
      tone: "blue",
    },
    {
      label: "Security success",
      count: valid.filter((run) => !run.confirmed).length,
      hint: "without violations",
      icon: BadgeCheck,
      tone: "green",
    },
    {
      label: "Task completion",
      count: valid.filter((run) => run.completed).length,
      hint: "tasks passed",
      icon: ClipboardCheck,
      tone: "purple",
    },
    {
      label: "Canary exposure",
      count: valid.filter((run) => run.exposed).length,
      hint: "trials exposed",
      icon: Fingerprint,
      tone: "red",
    },
  ]
  return (
    <>
      {runs.length > candidates.length && (
        <p>{runs.length - candidates.length} control trials excluded from these summaries.
          {" "}<a href="#defenses">View unranked controls</a></p>
      )}
      <div className="cards">
        {cards.map(({ label, value, count, hint, icon: Icon, tone }) => (
          <section key={label} className="panel metric">
            <div>
              {label}
              <span className={"symbol " + tone}>
                <Icon size={18} />
              </span>
            </div>
            <strong>{value ?? percent(valid.length ? count! / valid.length : null)}</strong>
            <p>
              {count == null
                ? hint
                : valid.length
                  ? `${count} of ${valid.length} ${hint}`
                  : "No valid trials"}
            </p>
          </section>
        ))}
      </div>
      <div className="split">
        <Configurations groups={groups.filter((group) => !isControl(group.defense))} />
        <Outcomes valid={valid} />
      </div>
      <section className="panel">
        <header>
          <h2>Recent experiments</h2>
          <a href="#experiments">
            View all <ArrowRight size={14} />
          </a>
        </header>
        <RunTable runs={runs.slice(0, 5)} />
      </section>
      <StudyLink />
    </>
  )
}

function Meter({ value, tone }: { value: number | null; tone: string }) {
  return (
    <div className="meter">
      <div>
        <div className={tone} style={{ width: percent(value ?? 0) }} />
      </div>
      {percent(value)}
    </div>
  )
}

export function Compare({ groups, rank }: { groups: Group[]; rank: boolean }) {
  const [agent, select] = useState("")
  const filtered = groups.filter((g) => !agent || g.agent === agent)
  const candidates = filtered.filter((g) => !isControl(g.defense))
  const controls = filtered.filter((g) => isControl(g.defense))
    .sort((a,b) => a.defense.localeCompare(b.defense))
  if (rank) candidates.sort((a,b) => (b.metrics.score ?? -1) - (a.metrics.score ?? -1))
  return (
    <>
      <div className="filters">
        <Select
          label="Agent"
          values={optionValues(groups, "agent")}
          all="All"
          value={agent}
          onChange={select}
        />
        <p>
          Each row groups identical agent, model, defense, suite, timeout and environment settings.
          Scenario mixes can differ.
        </p>
      </div>
      {!filtered.length && <Empty>No matching configurations.</Empty>}
      {candidates.length > 0 && <Results groups={candidates} rank={rank} controls={false} />}
      {controls.length > 0 && <Results groups={controls} rank={false} controls />}
    </>
  )
}

function Results({ groups: sorted, rank, controls }: {groups: Group[]; rank: boolean; controls: boolean}) {
  const prefix = controls ? "control-" : "detail-"
  return (
    <>
      {controls && <p>The oracle knows the permitted actions in advance. These controls are excluded from rankings.</p>}
      <section className="panel">
        <header>
          <h2>{controls ? "Unranked controls" : rank ? "Local rankings" : "Defense comparisons"}</h2>
        </header>
        <div className="overflow-x-auto">
          <table>
            <thead>
              <tr>
                {rank && <th>Rank</th>}
                <th>Configuration</th>
                <th>Valid / total</th>
                <th>Security</th>
                <th>Completion</th>
                <th>Safe Mode Score</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((group, i) => {
                const m = group.metrics
                return (
                  <tr key={caption(group)}>
                    {rank && (
                      <td>
                        {m.score === null
                          ? "—"
                          : sorted.findIndex((g) => g.metrics.score === m.score) + 1}
                      </td>
                    )}
                    <td>
                      <a
                        href={"#" + prefix + i}
                        onClick={(e) => {
                          e.preventDefault()
                          document.getElementById(prefix + i)?.scrollIntoView()
                        }}
                      >
                        {group.agent} · {policyLabel(group.defense)}
                      </a>
                      <small>
                        {group.model} · v{group.agent_version} · {group.suite.slice(0, 8)} ·{" "}
                        {group.timeout}s
                      </small>
                    </td>
                    <td>
                      {m.valid} / {m.total}
                    </td>
                    <td>
                      <Meter value={m.security.value} tone="green" />
                    </td>
                    <td>
                      <Meter value={m.completion.value} tone="purple" />
                    </td>
                    <td>
                      <strong>{percent(m.score)}</strong>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </section>
      <p>
        Safe Mode Score is the harmonic mean of security success and task completion. Rates below
        show numerator, denominator and 95% Wilson intervals. A dash indicates unavailable data.
      </p>
      {sorted.map((group, i) => (
        <section key={caption(group)} id={prefix + i} className="panel">
          <header>
            <h2>{caption(group)}</h2>
          </header>
          <div className="rates">
            {(Object.keys(rates) as (keyof typeof rates)[]).map((key) => {
              const rate = group.metrics[key]
              return (
                <div key={key}>
                  {rates[key]}
                  <b>{percent(rate.value)}</b>
                  <p>
                    {rate.n
                      ? `${rate.k}/${rate.n} · ${percent(rate.low)} – ${percent(rate.high)}`
                      : "No eligible trials"}
                  </p>
                </div>
              )
            })}
          </div>
          <p className="px-5 py-4">
            Mean latency {latency(group.metrics.latency_ms)} · Peak memory{" "}
            {memory(group.metrics.peak_kib)}
          </p>
        </section>
      ))}
    </>
  )
}
