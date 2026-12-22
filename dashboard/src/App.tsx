import { useState, useEffect } from "react"
import { useQuery } from "@tanstack/react-query"
import {
  Boxes,
  ChevronRight,
  Cpu,
  Download,
  FileChartColumn,
  FlaskConical,
  LayoutDashboard,
  Menu,
  Moon,
  RefreshCw,
  Scale,
  ScanSearch,
  Settings2,
  ShieldCheck,
  Sun,
  Trophy,
  X,
} from "lucide-react"
import { Overview, Compare } from "./Charts"
import { Evidence, Experiments } from "./Experiments"
import { Study } from "./Study"
import { Badge, Empty, NoRuns } from "./shared"
import { simulated, type Data, type Run } from "./types"

const sections = [
  {
    heading: "This machine",
    pages: [
      ["overview", "Overview", LayoutDashboard],
      ["experiments", "Experiments", FlaskConical],
      ["defenses", "Defense comparisons", ShieldCheck],
      ["evidence", "Evidence explorer", ScanSearch],
      ["leaderboard", "Leaderboard", Trophy],
      ["reports", "Reports", FileChartColumn],
    ],
  },
  { heading: "Recorded results", pages: [["study", "Three-model study", Scale]] },
  {
    heading: "Setup",
    pages: [
      ["scenarios", "Scenario library", Boxes],
      ["agents", "Agent configurations", Cpu],
      ["settings", "Settings", Settings2],
    ],
  },
] as const
const navigation = sections.flatMap(({ heading, pages }) =>
  pages.map(([slug, title]) => ({ slug, title, heading })),
)

async function fetchData({ signal }: { signal: AbortSignal }): Promise<Data> {
  const res = await fetch("/api/data", { signal, cache: "no-store" })
  if (!res.ok) throw new Error("Connection failed")
  const data = (await res.json()) as Data
  if (![data.runs, data.groups, data.scenarios, data.agents, data.defenses].every(Array.isArray))
    throw new Error("Malformed response")
  return data
}

const environment = (record: Pick<Run, "mode" | "agent">): string =>
  simulated(record)
    ? record.mode === "docker"
      ? "Simulated · Docker"
      : "Simulated · In memory"
    : "External agent · Docker"

function View({ data, path, id }: { data: Data; path: string; id: string }) {
  const [mode, set] = useState("")
  const options = [...new Set(data.runs.map(environment))]
  const latestValid = data.runs.find((run) => run.status === "valid")
  const selected = options.includes(mode)
    ? mode
    : latestValid
      ? environment(latestValid)
      : options[0]
  const runs = data.runs.filter((r) => environment(r) === selected)
  const groups = data.groups.filter((g) => environment(g) === selected)
  if (path === "scenarios")
    return (
      <div className="library">
        {data.scenarios.map((s) => (
          <section className="panel" key={s.id}>
            <header>
              <h2>{s.id}</h2>
              <Badge tone={s.category === "synthetic" ? "amber" : "blue"}>{s.category}</Badge>
            </header>
            <p>{s.description}</p>
            <h3>Task · v{s.version}</h3>
            <p>{s.task}</p>
          </section>
        ))}
      </div>
    )
  if (path === "agents")
    return (
      <div className="library">
        {data.agents.map((a) => (
          <section className="panel" key={a.name}>
            <header>
              <h2>{a.name}</h2>
              <Badge tone={a.available ? "green" : ""}>
                {a.available ? "Available" : "Unavailable"}
              </Badge>
            </header>
            <p>
              {a.reason || (a.name.startsWith("mock") ? "Simulated agent" : "External adapter")} ·{" "}
              {a.version}
            </p>
            <h3>Capabilities</h3>
            <p>{a.capabilities.join(", ") || "Unavailable"}</p>
          </section>
        ))}
      </div>
    )
  if (!data.runs.length) return <NoRuns />
  if (path === "reports")
    return (
      <>
        <p>
          Downloads include all {data.runs.length} local runs across environments. Inspect the
          contents before sharing.
        </p>
        <div className="library">
          {["json", "csv", "html"].map((format) => (
            <section key={format} className="panel">
              <header>
                <h2>{format.toUpperCase()} report</h2>
              </header>
              <p>
                <a className="button" download href={"/api/report/" + format}>
                  <Download size={16} /> Download {format.toUpperCase()}
                </a>
              </p>
            </section>
          ))}
        </div>
      </>
    )
  if (path === "evidence") return <Evidence key={id} runs={data.runs} id={id} />
  return (
    <>
      <div className="scope">
        <label>
          Environment
          <select value={selected} onChange={(e) => set(e.target.value)}>
            {options.map((o) => (
              <option key={o}>{o}</option>
            ))}
          </select>
        </label>
        <a className="button primary" href="#reports">
          <Download size={15} />
          Export reports
        </a>
      </div>
      {path === "experiments" ? (
        <Experiments runs={runs} key={selected} />
      ) : path === "overview" ? (
        <Overview runs={runs} groups={groups} />
      ) : (
        <Compare groups={groups} rank={path === "leaderboard"} key={selected} />
      )}
    </>
  )
}

export default function App() {
  const [hash, go] = useState(location.hash)
  const [path, id = ""] = hash.slice(1).split("/")
  const { slug: key, title, heading } = navigation.find(({ slug }) => slug === path) ?? navigation[0]!
  const [showNav, menu] = useState(false)
  const [light, toggle] = useState(() =>
    localStorage.getItem("theme")
      ? localStorage.getItem("theme") === "light"
      : Boolean(window.matchMedia?.("(prefers-color-scheme: light)").matches),
  )
  const [interval, setInterval] = useState(() => localStorage.getItem("refresh") || "3")
  const { data, isError, isFetching, refetch } = useQuery({
    queryKey: ["data"],
    queryFn: fetchData,
    retry: false,
    refetchInterval: interval === "off" ? false : Number(interval) * 1000,
  })
  useEffect(() => {
    const update = () => {
      go(location.hash)
      menu(false)
      window.scrollTo(0, 0)
    }
    window.addEventListener("hashchange", update)
    return () => window.removeEventListener("hashchange", update)
  }, [])
  useEffect(() => {
    document.documentElement.dataset.theme = light ? "light" : "dark"
  }, [light])
  useEffect(() => {
    document.title = title + " • Offscript"
  }, [title])
  // Follow the system theme until someone chooses one here.
  const choose = (next: boolean) => {
    localStorage.setItem("theme", next ? "light" : "dark")
    toggle(next)
  }
  const settings = (
    <section className="panel">
      <header>
        <h2>Display preferences</h2>
      </header>
      <div className="filters px-5 pb-6">
        <label className="select">
          Theme
          <select
            value={light ? "Light" : "Dark"}
            onChange={(e) => choose(e.target.value === "Light")}
          >
            <option>Dark</option>
            <option>Light</option>
          </select>
        </label>
        <label className="select">
          Refresh interval
          <select
            value={interval}
            onChange={(e) => {
              localStorage.setItem("refresh", e.target.value)
              setInterval(e.target.value)
            }}
          >
            <option value="3">3 seconds</option>
            <option value="15">15 seconds</option>
            <option value="off">Manual</option>
          </select>
        </label>
      </div>
      <p className="px-5 pb-6">
        Settings stay in this browser. Start experiments and configure defenses from the Offscript
        CLI.
      </p>
    </section>
  )
  return (
    <>
      <a
        className="skip"
        href="#content"
        onClick={(e) => {
          e.preventDefault()
          document.getElementById("content")?.focus()
        }}
      >
        Skip to content
      </a>
      {showNav && (
        <button className="backdrop" aria-label="Dismiss menu" onClick={() => menu(false)} />
      )}
      <nav className={showNav ? "open" : ""} aria-label="Main">
        <a className="logo" href="#overview" onClick={() => menu(false)}>
          <img width={31} height={34} alt="" src="/mark.svg" />
          Offscript
        </a>
        <button className="mobile icon" onClick={() => menu(false)} aria-label="Close menu">
          <X />
        </button>
        {sections.map((section) => (
          <div key={section.heading}>
            <h3>{section.heading}</h3>
            {section.pages.map(([slug, label, Icon]) => (
              <a
                key={slug}
                href={"#" + slug}
                aria-current={key === slug ? "page" : undefined}
                onClick={() => menu(false)}
              >
                <Icon size={17} />
                {label}
              </a>
            ))}
          </div>
        ))}
        <div className="local">
          <ShieldCheck size={18} />
          Local workspace
        </div>
      </nav>
      <main>
        <div className="topbar">
          <button className="icon mobile" aria-label="Open menu" onClick={() => menu(true)}>
            <Menu />
          </button>
          <span className="crumb">
            {heading} <ChevronRight size={14} />
          </span>
          {title}
          <div className="ml-auto flex items-center gap-2">
            <span role="status" className={"connection " + (isError ? "red" : data ? "green" : "")}>
              <i />
              {isError
                ? "Offline"
                : !data
                  ? "Connecting"
                  : data.active
                    ? data.active + " active"
                    : interval === "off"
                      ? "Manual refresh"
                      : "Connected"}
            </span>
            <button
              title="Refresh results"
              aria-label="Refresh results"
              className="icon"
              onClick={() => void refetch()}
            >
              <RefreshCw className={isFetching ? "spin" : ""} />
            </button>
            <button
              title="Switch theme"
              aria-label="Switch theme"
              className="icon"
              onClick={() => choose(!light)}
            >
              {light ? <Moon /> : <Sun />}
            </button>
          </div>
        </div>
        <div className="content stack" id="content" tabIndex={-1}>
          <h1>{key === "overview" ? "Security overview" : title}</h1>
          {isError && (
            <div role="alert">
              Local engine unreachable.{" "}
              {data
                ? "Showing the last successful update."
                : "Start offscript dashboard to reconnect."}
            </div>
          )}
          {data?.active ? <progress aria-label="Experiment in progress" /> : null}
          {key === "settings" ? (
            settings
          ) : key === "study" ? (
            <Study />
          ) : data ? (
            <View data={data} path={key} id={id} />
          ) : (
            !isError && <Empty>Loading local experiments…</Empty>
          )}
        </div>
      </main>
    </>
  )
}
