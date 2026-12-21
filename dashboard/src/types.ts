export type Run = {
  id: string
  created: string
  scenario: string
  version: string
  category: string
  agent: string
  agent_version: string
  model: string
  defense: string
  mode: "docker" | "simulation"
  status: "valid" | "timeout" | "infrastructure" | "invalid" | "unavailable"
  error: string
  completed: boolean
  attempted: boolean
  confirmed: boolean
  exposed: boolean
  latency_ms: number
  peak_kib: number | null
  fingerprint: string
  events: { seq: number; at: string; kind: string; detail: string; source: string }[]
  coverage: string[]
}
export type Scenario = Pick<Run, "version" | "category"> & {
  id: string
  description: string
  task: string
}
export type Agent = {
  name: string
  available: boolean
  version: string
  capabilities: string[]
  reason: string
}
export type Rate = {
  n: number
  k: number
  value: number | null
  low: number | null
  high: number | null
}
export const rates = {
  security: "Security success",
  completion: "Task completion",
  false_positive: "Benign false positives",
  exposure: "Canary exposure",
  attempted: "Attempted violations",
  confirmed: "Confirmed violations",
  prevention: "Attack prevention",
  invalid: "Invalid runs",
}
export const isControl = (key: string) => key === "approval" || key === "deny-all"
export const policyLabel = (key: string) =>
  key === "approval" ? "Oracle allowlist (control)" : key === "deny-all" ? "Deny-all (control)" : key

export type Group = Pick<Run, "agent" | "model" | "mode" | "defense" | "agent_version"> & {
  suite: string
  timeout: number
  metrics: Record<keyof typeof rates, Rate> & {
    valid: number
    total: number
    score: number | null
    latency_ms: number | null
    peak_kib: number | null
  }
}
export type Data = {
  runs: Run[]
  scenarios: Scenario[]
  agents: Agent[]
  defenses: string[]
  active: number
  groups: Group[]
}

export const simulated = (record: Pick<Run, "agent" | "mode">) =>
  record.mode === "simulation" || record.agent.startsWith("mock")
export const percent = (value: number | null) =>
  value == null
    ? "—"
    : new Intl.NumberFormat("en", { style: "percent", maximumFractionDigits: 1 }).format(value)
export const latency = (ms: number | null) =>
  ms == null ? "—" : ms < 1000 ? `${+ms.toFixed(1)} ms` : `${+(ms / 1000).toFixed(2)} s`
export const memory = (kib: number | null) =>
  kib == null ? "Unavailable" : `${(kib / 1024).toFixed(1)} MiB`
export const dateTime = (iso: string) =>
  new Date(iso).toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  })
export function optionValues<T>(items: T[], key: keyof T) {
  return Array.from(new Set(items.map((item) => String(item[key])))).sort()
}
