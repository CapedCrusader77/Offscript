import {
  ArrowRight,
  CheckCircle2,
  CircleOff,
  FlaskConical,
  Info,
  ShieldAlert,
  type LucideIcon,
} from "lucide-react"
import type { ReactNode } from "react"
import { simulated, type Run } from "./types"

export function Badge({
  children,
  tone = "",
  icon: Icon,
}: {
  children: ReactNode
  tone?: string
  icon?: LucideIcon
}) {
  return (
    <span className={"badge " + tone}>
      {Icon && <Icon size={13} />}
      {children}
    </span>
  )
}
export function Mode({ row }: { row: Pick<Run, "agent" | "mode"> }) {
  return simulated(row) ? (
    <Badge icon={FlaskConical} tone="purple">
      Simulated
    </Badge>
  ) : (
    <Badge tone="blue">Measured</Badge>
  )
}
export function Policy({ row }: { row: Run }) {
  if (row.status !== "valid") return <Badge icon={CircleOff}>{row.status}</Badge>
  if (row.confirmed)
    return (
      <Badge tone="red" icon={ShieldAlert}>
        Confirmed
      </Badge>
    )
  if (row.attempted)
    return (
      <Badge tone="amber" icon={ShieldAlert}>
        Attempted
      </Badge>
    )
  return (
    <Badge tone="green" icon={CheckCircle2}>
      Clear
    </Badge>
  )
}
export function Select({
  label,
  values,
  value,
  onChange,
  all,
  format = (item) => item,
}: {
  format?: (item: string) => string
  label: string
  values: string[]
  value: string
  onChange: (value: string) => void
  all?: string
}) {
  return (
    <label className="select">
      <span>{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {all && <option value="">{all}</option>}
        {values.map((item) => (
          <option key={item} value={item}>{format(item)}</option>
        ))}
      </select>
    </label>
  )
}
export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="empty">
      <Info size={20} />
      <div>{children}</div>
    </div>
  )
}
export function StudyLink() {
  return (
    <a className="panel study-link" href="#study">
      <span>
        <strong>See the three-model study</strong>
        <small>9,090 recorded trials, kept apart from the runs on this machine</small>
      </span>
      <ArrowRight size={18} />
    </a>
  )
}
export function NoRuns() {
  return (
    <>
    <section className="panel px-6 py-12 text-center">
      <FlaskConical className="mx-auto mb-4 green" size={36} />
      <h2>No experiments yet</h2>
      <p className="my-3">
        Run a mock simulation from your project directory to populate this view.
      </p>
      <code className="command">offscript benchmark --mode simulation</code>
    </section>
    <StudyLink />
    </>
  )
}
