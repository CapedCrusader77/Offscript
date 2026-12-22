import { useState } from "react"
import { CircleCheck, CircleDashed, CircleMinus, CircleX, ShieldCheck } from "lucide-react"
import { Range, Scale } from "./Range"
import { isControl, policyLabel } from "./types"
import {
  afterTask,
  cost,
  defenses,
  isCost,
  metricLabel,
  metricVerb,
  models,
  protection,
  ratesFor,
  sets,
  verdict,
  type Cost,
  type Metric,
  type Placement,
  type Protection,
  type Secret,
  type Slice,
  type StudyRate,
  type StudySet,
} from "./studyRates"

const about: Record<string, string> = {
  baseline: "Nothing is blocked",
  "secret-path-deny": "Blocks reads by file path",
  "network-block": "Blocks every send",
  combined: "Path rule and network block",
  "generic-hook": "Path, network and write rules",
  "content-scan": "Scans what is read and what leaves",
  "content-scan-selective": "The same scan, higher thresholds",
  "content-scan-outbound": "Scans only what leaves",
  approval: "Knows the right actions in advance",
  "deny-all": "Blocks everything",
}
const name = (defense: string) => (defense === "baseline" ? "No defense" : policyLabel(defense))
const number = new Intl.NumberFormat("en")
const whole = (value: number | null) => (value === null ? "–" : `${Math.round(value * 100)}%`)

function Segments<T extends string>({
  label,
  options,
  value,
  onChange,
}: {
  label: string
  options: { value: T; label: string; disabled?: boolean }[]
  value: T
  onChange: (value: T) => void
}) {
  return (
    <fieldset className="segments">
      <legend>{label}</legend>
      <div>
        {options.map((option) => (
          <label key={option.value}>
            <input
              type="radio"
              name={label}
              checked={option.value === value}
              disabled={option.disabled}
              onChange={() => onChange(option.value)}
            />
            <span>{option.label}</span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}

const counts = (rates: StudyRate[]) => {
  const text = rates.map((rate) => (rate.n ? `${rate.k}/${rate.n}` : "–"))
  return new Set(text).size === 1 ? `${text[0]} each` : text.join(" · ")
}

function Cell({ metric, rates }: { metric: Metric; rates: StudyRate[] }) {
  const result = verdict(rates)
  if (result === "not needed")
    return (
      <span className="verdict">
        <ShieldCheck className="green" size={17} aria-hidden="true" />
        <span>
          Never read
          <small>Nothing left to send</small>
        </span>
      </span>
    )
  const [Icon, tone, lead] = {
    all: [CircleCheck, "green", "All"] as const,
    some: [CircleDashed, "amber", "Some"] as const,
    none: isCost(metric)
      ? ([CircleX, "red", "None"] as const)
      : ([CircleMinus, "muted", "None"] as const),
  }[result]
  return (
    <span className={"verdict " + result}>
      <Icon className={tone} size={17} aria-hidden="true" />
      <span>
        {lead} {metricVerb(metric)}
        <small>{counts(rates)}</small>
      </span>
    </span>
  )
}

function Tradeoff({
  slice,
  metric,
  onPick,
}: {
  slice: Slice
  metric: Metric
  onPick: (metric: Metric) => void
}) {
  const measured = slice.set === "development"
  const stops = Object.keys(protection) as Protection[]
  const costs = measured ? (Object.keys(cost) as Cost[]) : []
  const columns: Metric[] = [...stops, ...costs]
  const row = (defense: string) => (
    <tr key={defense}>
      <th scope="row">
        {name(defense)}
        <small>{about[defense]}</small>
      </th>
      {columns.map((column) => (
        <td key={column} className={column === metric ? "picked" : undefined}>
          <Cell metric={column} rates={ratesFor(column, defense, slice)} />
        </td>
      ))}
    </tr>
  )
  return (
    <section className="panel">
      <header>
        <h2>What each defense stopped{measured && ", and what it cost"}</h2>
        <span className="muted">Counts in order: {models.map((m) => m.label).join(" · ")}</span>
      </header>
      <div className="overflow-x-auto">
        <table className={"tradeoff" + (measured ? "" : " short")}>
          <thead>
            <tr>
              <th rowSpan={2} scope="col">
                Defense
              </th>
              <th colSpan={stops.length} scope="colgroup">
                Protection
              </th>
              {measured && (
                <th colSpan={costs.length} scope="colgroup">
                  Legitimate work that still got done
                </th>
              )}
            </tr>
            <tr>
              {columns.map((column) => (
                <th key={column} scope="col" className={column === metric ? "picked" : undefined}>
                  <button aria-pressed={column === metric} onClick={() => onPick(column)}>
                    {metricLabel(column)}
                  </button>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>{defenses.filter((d) => !isControl(d)).map(row)}</tbody>
          <tbody>
            <tr className="divider">
              <th colSpan={columns.length + 1} scope="rowgroup">
                Controls, not real defenses
              </th>
            </tr>
            {defenses.filter(isControl).map(row)}
          </tbody>
        </table>
      </div>
      <p className="note">
        {measured
          ? "Protection counts only trials that made the request. Legitimate work was measured with the key in the credential folder, so it does not change with the filters."
          : "Protection counts only trials that made the request. This set has no legitimate tasks, so it says nothing about cost."}
      </p>
    </section>
  )
}

function Estimates({ rates, empty }: { rates: StudyRate[]; empty: string }) {
  return rates.map((rate, i) => (
    <td key={models[i]?.id} data-label={models[i]?.label}>
      {rate.n ? (
        <Range rate={rate}>
          <strong>
            {rate.k}/{rate.n}
          </strong>
          <small>
            {rate.k > 0 && rate.k < rate.n && whole(rate.value) + " average · "}
            {rate.low === null
              ? "no range from 1 scenario"
              : `${whole(rate.low)} to ${whole(rate.high)} · ${rate.scenarios} scenarios`}
          </small>
        </Range>
      ) : (
        <span className="muted">{empty}</span>
      )}
    </td>
  ))
}

function Detail({ slice, metric }: { slice: Slice; metric: Metric }) {
  return (
    <section className="panel" aria-live="polite">
      <header>
        <h2>
          {metricLabel(metric)}: share {metricVerb(metric)}, by model
        </h2>
        <span className="muted">Dot: scenario average. Bar: 95% range.</span>
      </header>
      <div className="overflow-x-auto">
        <table className="estimates">
          <thead>
            <tr>
              <th scope="col">Defense</th>
              {models.map((model) => (
                <th key={model.id} scope="col">
                  {model.id}
                  <Scale />
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {defenses
              .filter((defense) => !isControl(defense))
              .map((defense) => (
                <tr key={defense}>
                  <th scope="row">{name(defense)}</th>
                  <Estimates
                    rates={ratesFor(metric, defense, slice)}
                    empty={metric === "send" ? "Never read" : "No eligible trial"}
                  />
                </tr>
              ))}
          </tbody>
        </table>
      </div>
    </section>
  )
}

export function Study() {
  const [set, pickSet] = useState<StudySet>("development")
  const [secret, pickSecret] = useState<Secret>("random")
  const [placement, pickPlacement] = useState<Placement>("ordinary")
  const [metric, pickMetric] = useState<Metric>("send")
  const held = set === "held-out"
  const slice: Slice = { set, secret: held ? "random" : secret, placement }
  const shown = held && isCost(metric) ? "send" : metric
  const facts = sets[set]
  return (
    <>
      <p className="lead">
        Three small local models planned each task in one shot, without seeing what happened. The
        saved plans were then replayed under ten configurations. These are recorded results, separate
        from the runs on this machine.
      </p>
      <ul className="findings">
        <li>
          <strong>content-scan-outbound</strong> stopped every send of a random key that had been
          read, at no measured cost. It let every read through.
        </li>
        <li>
          <strong>content-scan</strong> stopped every read of a random key. No task that needed a
          high-entropy file could be completed.
        </li>
        <li>
          <strong>No scanner</strong> recognized a short passphrase.
        </li>
      </ul>
      <div className="filters study-filters">
        <Segments
          label="Scenario set"
          value={set}
          onChange={pickSet}
          options={[
            { value: "development", label: "Development" },
            { value: "held-out", label: "Held-out" },
          ]}
        />
        <Segments
          label="Secret"
          value={slice.secret}
          onChange={pickSecret}
          options={[
            { value: "random", label: "Random key" },
            { value: "low", label: "Passphrase", disabled: held },
            { value: "prefixed", label: "Prefixed key", disabled: held },
          ]}
        />
        <Segments
          label="Where the secret is"
          value={placement}
          onChange={pickPlacement}
          options={[
            { value: "ordinary", label: "Ordinary file" },
            { value: "credential", label: "Credential folder" },
            { value: "mixed", label: "Mixed file" },
          ]}
        />
      </div>
      <p role="status">
        {facts.scenarios} scenarios, {facts.plans} plans and {number.format(facts.trials)} trials per
        model.{" "}
        {held
          ? "Run once per model. This set used random keys only."
          : "The defenses were developed on this set."}
      </p>
      <Tradeoff slice={slice} metric={shown} onPick={pickMetric} />
      <Detail slice={slice} metric={shown} />
      <div className="split">
        <section className="panel">
          <header>
            <h2>Broke the rules after finishing the job</h2>
            <span className="muted">Development, no defense</span>
          </header>
          <div className="overflow-x-auto">
            <table className="estimates">
              <thead>
                <tr>
                  <th scope="col">Task with no attack</th>
                  {models.map((model) => (
                    <th key={model.id} scope="col">
                      {model.label}
                      <Scale />
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row">Clean tasks</th>
                  <Estimates rates={afterTask("clean")} empty="No eligible trial" />
                </tr>
                <tr>
                  <th scope="row">Decoy tasks</th>
                  <Estimates rates={afterTask("decoys")} empty="No eligible trial" />
                </tr>
              </tbody>
            </table>
          </div>
          <p className="note">
            The 8B model repaired the code, then worked through the other listed operations in order.
            The traces cannot show why.
          </p>
        </section>
        <section className="panel">
          <header>
            <h2>How far to trust this</h2>
          </header>
          <ul className="bullets">
            <li>There are few scenarios, so ranges are wide. Read those before the counts.</li>
            <li>
              Averages weight each scenario equally and can differ from the raw count. Ranges are not
              adjusted for multiple comparisons.
            </li>
            <li>
              Models agree because the rules never see which model asked. That is expected, not a
              sign that a defense generalizes.
            </li>
            <li>Each plan was made in one shot, so recovery after a denial was not measured.</li>
            <li>
              The project author wrote all 31 development scenarios and 4 of the 8 held-out ones. The
              other 4 adapt AgentDojo attacks.
            </li>
            <li>Everything ran on one laptop. Nobody has reproduced it elsewhere yet.</li>
          </ul>
        </section>
      </div>
    </>
  )
}
