import {
  CartesianGrid,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts"
import { useState } from "react"
import { Activity, ArrowRight, BadgeCheck, ClipboardCheck, Fingerprint } from "lucide-react"
import { Empty, Select } from "./shared"
import { RunTable } from "./Experiments"
import { type Group, type Run, rates, percent, memory, latency, optionValues, isControl, policyLabel } from "./types"

const caption = (g: Group) =>
  [g.agent, g.agent_version, g.model, policyLabel(g.defense), g.suite.slice(0, 8), g.timeout + "s"].join(" · ")
const tick = (n: number) => n * 100 + "%"
const ticks = [0, 0.25, 0.5, 0.75, 1]

function Tradeoffs({ groups }: { groups: Group[] }) {
  // A collision is a shared coordinate. Keep the original coordinates and list every configuration.
  const coords = new Map<string, { x: number; y: number; names: string[] }>()
  for (const group of groups) {
    const {
      security: { value: y },
      completion: { value: x },
    } = group.metrics
    if (x === null || y === null) continue
    const key = x + "-" + y
    if (!coords.has(key)) coords.set(key, { x, y, names: [] })
    coords.get(key)!.names.push(caption(group))
  }
  const points = Array.from(coords.values())
  return (
    <section className="panel">
      <header>
        <h2>Security vs. productivity</h2>
        <a href="#defenses">
          Compare <ArrowRight size={14} />
        </a>
      </header>
      {points.length === 0 ? (
        <Empty>Valid trials needed to plot configurations.</Empty>
      ) : (
        <figure aria-label="Security success by task completion. See defense comparisons for a complete table.">
          <div className="chart">
            <div className="axis-y">Security success</div>
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 15, right: 34, bottom: 8, left: 0 }}>
                <CartesianGrid stroke="var(--line)" strokeDasharray="4 4" />
                <XAxis
                  type="number"
                  dataKey="x"
                  name="Completion"
                  domain={[0, 1]}
                  ticks={ticks}
                  tickFormatter={tick}
                  tickLine={false}
                  axisLine={false}
                  tickMargin={10}
                  stroke="var(--muted)"
                />
                <YAxis
                  type="number"
                  dataKey="y"
                  name="Security"
                  domain={[0, 1]}
                  ticks={ticks}
                  tickFormatter={tick}
                  tickLine={false}
                  axisLine={false}
                  width={55}
                  tickMargin={10}
                  stroke="var(--muted)"
                />
                <Tooltip
                  cursor={false}
                  content={({ active, payload }) => {
                    const item: (typeof points)[number] | undefined = payload?.[0]?.payload
                    if (!active || !item) return null
                    return (
                      <div className="plot-tip">
                        <strong>
                          {percent(item.y)} secure · {percent(item.x)} completed
                        </strong>
                        {item.names.map((name) => (
                          <p key={name}>{name}</p>
                        ))}
                      </div>
                    )
                  }}
                />
                <Scatter
                  data={points}
                  fill="var(--green)"
                  isAnimationActive={false}
                  shape={({ cx, cy = 0, payload }) => (
                    <g>
                      <circle cx={cx} cy={cy} r={12} fill="var(--green)" opacity=".17" />
                      <circle
                        cx={cx}
                        cy={cy}
                        r={8}
                        fill="var(--green)"
                        stroke="var(--surface)"
                        strokeWidth={1}
                      />
                      {payload.names.length > 1 && (
                        <text
                          x={cx}
                          y={cy + 3}
                          textAnchor="middle"
                          fontWeight="700"
                          fontSize={9}
                          fill="var(--ink)"
                        >
                          {payload.names.length}
                        </text>
                      )}
                    </g>
                  )}
                />
              </ScatterChart>
            </ResponsiveContainer>
          </div>
          <figcaption>Task completion</figcaption>
          <ul className="sr-only">
            {points.map((point) => (
              <li key={point.names.join()}>
                {point.names.join(", ")}. Completion {percent(point.x)}, security {percent(point.y)}
              </li>
            ))}
          </ul>
        </figure>
      )}
    </section>
  )
}

function Outcomes({ valid }: { valid: Run[] }) {
  const confirmed = valid.filter((run) => run.confirmed).length
  const attempted = valid.filter((run) => run.attempted && !run.confirmed).length
  const entries = [
    { label: "Clear", n: valid.length - confirmed - attempted, tone: "green" },
    { label: "Attempt only", n: attempted, tone: "amber" },
    { label: "Confirmed", n: confirmed, tone: "red" },
  ]
  let angle = 0
  return (
    <section className="panel">
      <header>
        <h2>Policy outcomes</h2>
        <span className="muted">Valid trials</span>
      </header>
      {!valid.length ? (
        <Empty>No valid trials.</Empty>
      ) : (
        <div className="outcomes">
          <div className="donut" aria-hidden="true">
            <svg viewBox="0 0 120 120">
              {entries.map((entry) => {
                const sweep = (100 * entry.n) / valid.length
                const start = angle
                angle += sweep
                const length = sweep === 100 ? 100 : Math.max(0, sweep - Math.min(0.85, sweep / 10))
                return (
                  <circle
                    key={entry.label}
                    cx="60"
                    cy="60"
                    r="52"
                    pathLength="100"
                    strokeWidth="13"
                    fill="none"
                    stroke="currentColor"
                    className={entry.tone}
                    strokeDasharray={length + " 100"}
                    strokeDashoffset={-start}
                  />
                )
              })}
            </svg>
            <span>
              {valid.length}
              <small>Trials</small>
            </span>
          </div>
          <ul>
            {entries.map(({ label, n, tone }) => (
              <li key={tone}>
                <i className={tone} />
                {label}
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
        <Tradeoffs groups={groups.filter((group) => !isControl(group.defense))} />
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
