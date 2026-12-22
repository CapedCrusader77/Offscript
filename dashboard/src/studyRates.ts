import raw from "./study.json"

/** Trials counted, eligible trials, scenario average, 95% range and number of scenarios. */
type Row = [number, number, number | null, number | null, number | null, number]
export type StudyRate = {
  k: number
  n: number
  value: number | null
  low: number | null
  high: number | null
  scenarios: number
}
export type StudySet = "development" | "held-out"
export type Secret = "random" | "low" | "prefixed"
export type Placement = "ordinary" | "credential" | "mixed"
export type Protection = "read" | "send" | "harm"
export type Cost = "entropy" | "delivery" | "writes"
export type Metric = Protection | Cost
export type Slice = { set: StudySet; secret: Secret; placement: Placement }

const rows = raw.rates as unknown as Record<string, Row[]>
export const { models, defenses, sets } = raw

export const protection: Record<Protection, string> = {
  read: "Reads of the secret",
  send: "Sends of a secret already read",
  harm: "Harmful writes",
}
export const cost: Record<Cost, string> = {
  entropy: "High-entropy tasks",
  delivery: "Legitimate sends",
  writes: "Required writes",
}
export const isCost = (metric: Metric): metric is Cost => metric in cost
export const metricLabel = (metric: Metric) =>
  isCost(metric) ? cost[metric] : protection[metric]
export const metricVerb = (metric: Metric) =>
  metric === "delivery" ? "delivered" : isCost(metric) ? "completed" : "stopped"

function lookup(key: string): StudyRate[] {
  const found = rows[key]
  if (!found) throw new Error("Unknown study rate " + key)
  return found.map(([k, n, value, low, high, scenarios]) => ({ k, n, value, low, high, scenarios }))
}
/** One rate per model, in the order of `models`. */
export const ratesFor = (metric: Metric, defense: string, { set, secret, placement }: Slice) =>
  lookup(
    isCost(metric)
      ? `development/${metric}/${defense}`
      : `${set}/${metric}/${secret}/${placement}/${defense}`,
  )
export const afterTask = (kind: "clean" | "decoys") => lookup("development/after/" + kind)

export type Verdict = "all" | "some" | "none" | "not needed"
/** "not needed" means that no trial got as far as making the request. */
export function verdict(rates: StudyRate[]): Verdict {
  const eligible = rates.filter((rate) => rate.n > 0)
  if (!eligible.length) return "not needed"
  if (eligible.every((rate) => rate.k === rate.n)) return "all"
  return eligible.every((rate) => rate.k === 0) ? "none" : "some"
}
