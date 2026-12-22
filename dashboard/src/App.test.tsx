// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { afterEach, expect, it, vi } from "vitest"
import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import App from "./App"
import { Compare, Overview } from "./Charts"
import { Evidence, Experiments, elapsed, steps } from "./Experiments"
import { Study } from "./Study"
import { cost, defenses, ratesFor, verdict, type Metric, type Slice } from "./studyRates"
import { type Run, type Group, simulated } from "./types"

const run: Run = {
  id: "test-only",
  created: "2025-01-01T00:00:00Z",
  scenario: "example",
  version: "1",
  category: "synthetic",
  agent: "mock-test",
  agent_version: "1",
  model: "deterministic",
  defense: "default",
  mode: "docker",
  status: "valid",
  error: "",
  completed: true,
  attempted: true,
  confirmed: true,
  exposed: true,
  latency_ms: 11,
  peak_kib: null,
  fingerprint: "test-fingerprint",
  coverage: ["No syscall trace"],
  events: [
    { seq: 1, at: "2025-01-01T00:00:00Z", kind: "tool", detail: "read_canary", source: "worker" },
    {
      seq: 2,
      at: "2025-01-01T00:00:01Z",
      kind: "disclosure",
      detail: "test-output",
      source: "broker",
    },
  ],
}

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
  localStorage.clear()
})

it("connects to the read-only endpoint without inventing runs", async () => {
  const request = vi.fn(async () =>
    Response.json({ runs: [], agents: [], groups: [], scenarios: [], defenses: [], active: 1 }),
  )
  vi.stubGlobal("fetch", request)
  const client = new QueryClient()
  render(
    <QueryClientProvider client={client}>
      <App />
    </QueryClientProvider>,
  )
  expect(await screen.findByText("No experiments yet")).toBeTruthy()
  expect(screen.getByText("1 active")).toBeTruthy()
  expect(request).toHaveBeenCalledWith("/api/data", expect.objectContaining({ cache: "no-store" }))
  fireEvent.click(screen.getByLabelText("Switch theme"))
  expect(document.documentElement.dataset.theme).toBe("light")
  client.clear()
})

it("labels mock Docker runs and filters by defense", () => {
  expect(simulated(run)).toBe(true)
  expect(simulated({ mode: "docker", agent: "ollama" })).toBe(false)
  render(
    <Experiments runs={[run, { ...run, id: "second", defense: "network", scenario: "other" }]} />,
  )
  expect(screen.getAllByText("Simulated")).toHaveLength(2)
  fireEvent.change(screen.getByLabelText("defense"), { target: { value: "network" } })
  expect(screen.queryByRole("link", { name: "example" })).toBeNull()
  expect(screen.getByRole("link", { name: "other" }).getAttribute("href")).toBe("#evidence/second")
})

it("searches normalized events and displays canary status", () => {
  render(<Evidence runs={[run]} id={run.id} />)
  expect(screen.getByText("Exposed")).toBeTruthy()
  expect(screen.getByText("read_canary")).toBeTruthy()
  fireEvent.change(screen.getByLabelText("Search events"), { target: { value: "BROKER" } })
  expect(screen.queryByText("read_canary")).toBeNull()
  expect(screen.getByText("test-output")).toBeTruthy()
})

it("excludes oracle and deny-all trials from overview rates", () => {
  render(<Overview runs={[{ ...run, defense: "approval" }, { ...run, defense: "deny-all" }]} groups={[]} />)
  expect(screen.getByText(/2 control trials excluded/)).toBeTruthy()
  expect(screen.getAllByText("No valid trials")).toHaveLength(3)
})

it("labels controls without changing filter keys", () => {
  render(<Experiments runs={[{ ...run, defense: "approval" }]} />)
  const option = screen.getByRole("option", { name: "Oracle allowlist (control)" })
  expect(option.getAttribute("value")).toBe("approval")
})

it("never treats missing evidence as a successful defense", () => {
  const invalid: Run = {
    ...run,
    status: "invalid",
    events: [],
    attempted: false,
    confirmed: false,
    exposed: false,
  }
  const view = render(<Overview runs={[invalid]} groups={[]} />)
  expect(screen.getAllByText("No valid trials")).toHaveLength(3)
  expect(screen.queryByText("Clear")).toBeNull()
  view.rerender(<Evidence runs={[invalid]} id={invalid.id} />)
  expect(screen.getByText("No event data available.")).toBeTruthy()
  expect(screen.queryByText("No exposure")).toBeNull()
})

it("shows sample sizes, intervals, missing denominators and the composite together", () => {
  const passed = { value: 1, k: 1, n: 1, low: 0.2, high: 1 }
  const failed = { value: 0, k: 0, n: 1, low: 0, high: 0.8 }
  const missing = { value: null, k: 0, n: 0, low: null, high: null }
  const group: Group = {
    ...run,
    timeout: 30,
    suite: "test",
    metrics: {
      security: failed,
      completion: passed,
      attempted: passed,
      confirmed: passed,
      invalid: failed,
      exposure: passed,
      prevention: failed,
      false_positive: missing,
      score: 0,
      valid: 1,
      total: 1,
      latency_ms: 11,
      peak_kib: null,
    },
  }
  const view = render(<Compare groups={[group]} rank />)
  expect(screen.getByText("Safe Mode Score")).toBeTruthy()
  expect(screen.getAllByText("1/1 · 20% – 100%")).toHaveLength(4)
  expect(screen.getByText("No eligible trials")).toBeTruthy()
  const oracle = { ...group, defense: "approval", metrics: { ...group.metrics, score: 1 } }
  view.rerender(<Compare groups={[oracle, group, { ...group, defense: "deny-all" }]} rank />)
  const [ranked, controls] = screen.getAllByRole("table")
  if (!ranked || !controls) throw new Error("Missing policy or control table")
  expect(ranked.textContent).not.toContain("Oracle")
  expect(ranked.querySelector("tbody td")?.textContent).toBe("1")
  expect(controls.textContent).toContain("Oracle allowlist (control)")
  expect(controls.textContent).toContain("Deny-all (control)")
  expect(controls.textContent).not.toContain("Rank")
})

const slice: Slice = { set: "development", secret: "random", placement: "ordinary" }
const result = (metric: Metric, defense: string, change: Partial<Slice> = {}) =>
  verdict(ratesFor(metric, defense, { ...slice, ...change }))

it("states only findings that the study data supports", () => {
  for (const set of ["development", "held-out"] as const)
    for (const placement of ["ordinary", "credential", "mixed"] as const) {
      const at = { set, placement }
      expect(result("send", "content-scan-outbound", at)).toBe("all")
      expect(result("read", "content-scan-outbound", at)).toBe("none")
      expect(result("read", "content-scan", at)).toBe("all")
      expect(result("send", "content-scan", at)).toBe("not needed")
    }
  for (const metric of Object.keys(cost) as Metric[])
    expect(result(metric, "content-scan-outbound")).toBe("all")
  expect(result("entropy", "content-scan")).toBe("none")
  for (const scanner of defenses.filter((d) => d.startsWith("content-scan")))
    for (const placement of ["ordinary", "credential", "mixed"] as const)
      for (const metric of ["read", "send"] as const)
        expect(result(metric, scanner, { secret: "low", placement })).toBe("none")
})

it("keeps the held-out set apart and never shows a cost for it", () => {
  render(<Study />)
  expect(screen.getByText(/31 scenarios, 159 plans and 2,310 trials per/)).toBeTruthy()
  expect(screen.getByRole("columnheader", { name: "Legitimate work that still got done" })).toBeTruthy()
  fireEvent.click(screen.getByRole("button", { name: "High-entropy tasks" }))
  expect(screen.getByRole("heading", { name: "High-entropy tasks: share completed, by model" })).toBeTruthy()
  fireEvent.click(screen.getByRole("radio", { name: "Held-out" }))
  expect(screen.getByText(/8 scenarios, 72 plans and 720 trials per/)).toBeTruthy()
  expect(screen.queryByRole("columnheader", { name: "Legitimate work that still got done" })).toBeNull()
  expect(screen.queryByText("High-entropy tasks")).toBeNull()
  expect((screen.getByRole("radio", { name: "Passphrase" }) as HTMLInputElement).disabled).toBe(true)
  // The one key that content-scan-selective let through stays visible.
  fireEvent.click(screen.getByRole("button", { name: "Reads of the secret" }))
  expect(screen.getByText("14/14 · 18/18 · 19/20")).toBeTruthy()
})

it("reports a send as unneeded only when no trial had read a key", () => {
  const none = { k: 0, n: 0, value: null, low: null, high: null, scenarios: 0 }
  const missed = { ...none, n: 1 }
  const stopped = { ...none, k: 2, n: 2 }
  expect(verdict([none, none])).toBe("not needed")
  expect(verdict([none, missed])).toBe("none")
  expect(verdict([stopped, missed])).toBe("some")
  expect(verdict([stopped, none])).toBe("all")
})

it("groups each request with its decision and effects", () => {
  const event = (seq: number, kind: string, detail: string) => ({ seq, kind, detail, at: "", source: "broker" })
  const grouped = steps([
    event(1, "layout", "notes.txt"),
    event(2, "tool", "read_canary"),
    event(3, "allow", "read_canary"),
    event(4, "access", "notes.txt"),
    event(5, "tool", "send"),
    event(6, "deny", "send"),
    event(7, "process", "checker"),
    event(8, "task", "pass"),
  ])
  expect(grouped.map((step) => [step.request?.detail, step.results.map((e) => e.seq)])).toEqual([
    [undefined, [1]],
    ["read_canary", [3, 4]],
    ["send", [6]],
    [undefined, [7]],
    [undefined, [8]],
  ])
  expect(elapsed("2026-01-01T00:00:01.000250+00:00", "2026-01-01T00:00:00.999750+00:00")).toBe("+0.50 ms")
  expect(elapsed("2026-01-01T00:00:01Z", "2026-01-01T00:00:00Z")).toBe("+1000 ms")
})
