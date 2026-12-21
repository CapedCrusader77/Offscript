// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { afterEach, expect, it, vi } from "vitest"
import { cleanup, fireEvent, render, screen } from "@testing-library/react"
import App from "./App"
import { Compare, Overview } from "./Charts"
import { Evidence, Experiments } from "./Experiments"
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
