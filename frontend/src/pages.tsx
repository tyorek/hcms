import { useEffect, useMemo, useState, type FormEvent } from "react"
import { useNavigate, useOutletContext } from "react-router-dom"
import { SCOPES, TYPE_LABEL, TYPE_ORDER, ago, api, formatBytes, shortHash } from "./api"
import type { AptStatus, AuditRow, Backup, Check, ComplianceRow, Device, DiffEntry, AnaRun, IsaacFile, IsaacRun, Job, LogRow, Posture, ShellContext, TriageReport, UiConfig } from "./types"
import { Banner, DiffView, Empty, Pill } from "./ui"

async function waitJob(id: string, attempts = 400): Promise<Job> {
  for (let attempt = 0; attempt < attempts; attempt += 1) {   // 400 x 0.7 s ~ 5 min; upgrades pass a larger number
    const job = await api<Job>(`/api/jobs/${id}`)
    if (job.status === "succeeded" || job.status === "failed" || job.status === "cancelled") return job
    await new Promise((resolve) => window.setTimeout(resolve, 700))
  }
  throw new Error("the job is still running; check the Jobs page")
}


// Confirmation phrases are compared loosely on spacing and case, then sent back exactly as the server issued them.
// The Confirm upgrade button used to stay disabled until the typed text matched character for character, and
// .btn-danger had no disabled style, so a small mismatch looked like a dead button and no request was sent.
function confirmationMatches(typed: string, expected: string): boolean {
  const norm = (value: string) => value.trim().replace(/\s+/g, ' ').toUpperCase()
  return expected.length > 0 && norm(typed) === norm(expected)
}

function useShell() {
  return useOutletContext<ShellContext>()
}

// Live view of a running serial job (upgrade dry-run or rollout): bar, current server, pass/fail per server, log.
// Device lines come from the job log as "[i/n] name: ok (...)" / "FAILED: reason" / "skipped: ..." (orchestrator).
function JobProgress({ jobId, title }: { jobId: string; title: string }) {
  const [job, setJob] = useState<Job | null>(null)
  const [logs, setLogs] = useState<LogRow[]>([])
  useEffect(() => {
    let stop = false
    async function tick() {
      try {
        const [j, l] = await Promise.all([api<Job>(`/api/jobs/${jobId}`), api<LogRow[]>(`/api/jobs/${jobId}/logs`)])
        if (stop) return
        setJob(j)
        setLogs(l)
        if (j.status === "queued" || j.status === "running") window.setTimeout(() => void tick(), 1500)
      } catch {
        if (!stop) window.setTimeout(() => void tick(), 3000)
      }
    }
    void tick()
    return () => { stop = true }
  }, [jobId])
  const lines = logs.map((row) => /^\[(\d+)\/(\d+)\] (\S+): (.*)$/.exec(row.message)).filter((m): m is RegExpExecArray => m !== null)
  const byDevice = new Map<string, string>()
  for (const m of lines) byDevice.set(m[3], m[4])
  const finished = [...byDevice.entries()].filter(([, s]) => /^(ok|skipped|FAILED)/.test(s))
  const failed = finished.filter(([, s]) => s.startsWith("FAILED")).length
  const passed = finished.filter(([, s]) => s.startsWith("ok")).length
  const running = job?.status === "queued" || job?.status === "running"
  const last = lines.length ? lines[lines.length - 1] : null
  return (
    <div className="card" style={{ marginTop: 12 }}>
      <h2>{title} <Pill status={job?.status ?? "queued"} /></h2>
      <div className="bar" style={{ height: 10, margin: "8px 0" }}><i style={{ width: `${job?.progress ?? 0}%` }} /></div>
      <p className="muted">
        {job?.progress ?? 0}%{last ? ` · server ${last[1]} of ${last[2]}` : ""} · {passed} passed · {failed} failed
        {running && last ? ` · now: ${last[3]} (${last[4]})` : job && !running ? ` · ${job.message}` : ""}
      </p>
      {finished.map(([name, state]) => (
        <div key={name} className="check">
          <span><Pill status={state.startsWith("ok") ? "ok" : state.startsWith("skipped") ? "skipped" : "failed"} /> {name}</span>
          <span className={state.startsWith("FAILED") ? "" : "faint"}>{state}</span>
        </div>
      ))}
      <details style={{ marginTop: 8 }} open={failed > 0}>
        <summary className="muted">Log ({logs.length} lines)</summary>
        <pre className="diff" style={{ maxHeight: 260, overflow: "auto" }}>{logs.map((row) => `${row.created_at.slice(11, 19)}  ${row.message}`).join("\n")}</pre>
      </details>
    </div>
  )
}

export function LoginPage() {
  const navigate = useNavigate()
  const [username, setUsername] = useState("admin")
  const [password, setPassword] = useState("")
  const [error, setError] = useState("")
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError("")
    try {
      await api("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) })
      navigate("/")
    } catch (err) {
      setError(err instanceof Error ? err.message : "sign-in failed")
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-wrap">
      <form className="card login" onSubmit={(event) => void submit(event)}>
        <div className="brand" style={{ marginBottom: 16 }}>
          <div className="mark" aria-hidden="true"><i /><i /><i /><i /></div>
          <div>
            <strong>HCMS</strong>
            <span>Sign in</span>
          </div>
        </div>
        <h1>Configuration control</h1>
        <p className="lede">Backups, drift, and restores for the lab. A restore or upgrade does not run until you confirm the dry-run.</p>
        {error && <Banner kind="bad">{error}</Banner>}
        <div className="grid" style={{ marginTop: 16 }}>
          <label className="field">Username<input value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" /></label>
          <label className="field">Password<input type="password" value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" /></label>
          <button className="btn" type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        </div>
      </form>
    </div>
  )
}

export function DashboardPage() {
  const { me } = useShell()
  const [devices, setDevices] = useState<Device[] | null>(null)
  const [jobs, setJobs] = useState<Job[]>([])
  const [posture, setPosture] = useState<Posture | null>(null)
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const [busy, setBusy] = useState("")

  function load() {
    return Promise.all([api<Device[]>("/api/devices"), api<Job[]>("/api/jobs?limit=6"), api<Posture>("/api/posture")]).then(
      ([nextDevices, nextJobs, nextPosture]) => {
        setDevices(nextDevices)
        setJobs(nextJobs)
        setPosture(nextPosture)
      },
    )
  }

  useEffect(() => {
    load().catch((err: Error) => setError(err.message))
  }, [])

  async function runBulk(path: string, label: string) {
    setBusy(path)
    setError("")
    setNotice("")
    try {
      const queued = await api<Job>(path, { method: "POST", body: "{}" })
      const done = await waitJob(queued.id)
      if (done.status !== "succeeded") throw new Error(done.message)
      setNotice(done.message)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : `${label} failed`)
    } finally {
      setBusy("")
    }
  }

  if (error) return <Banner kind="bad">{error}</Banner>
  if (!devices) return <p className="muted">Loading the lab…</p>
  const counts = devices.reduce<Record<string, number>>((acc, device) => {
    acc[device.compliance_status] = (acc[device.compliance_status] ?? 0) + 1
    return acc
  }, {})

  return (
    <>
      <header className="top">
        <div>
          <h1>Lab status</h1>
          <p className="lede">Last backup, compliance, and anything currently running. A needs-setup badge means an enrollment step is still open. Approving a baseline is what drift is measured against.</p>
        </div>
        <div className="row">
          <button className="btn-ghost" type="button" disabled={me.role === "viewer" || busy !== ""} onClick={() => void runBulk("/api/devices/health", "Health check")}>
            {busy === "/api/devices/health" ? "Checking…" : "Check health"}
          </button>
          <button className="btn" type="button" disabled={me.role === "viewer" || busy !== ""} onClick={() => void runBulk("/api/backups/run", "Backup")}>
            {busy === "/api/backups/run" ? "Backing up…" : "Back up everything"}
          </button>
        </div>
      </header>
      {notice && <Banner kind="ok">{notice}</Banner>}
      {posture && (
        <section className="grid stats">
          <div className="card stat">
            <span>Off-node copy</span>
            <b>{posture.offnode.ok === null ? "not run" : posture.offnode.ok ? "verified" : "failed"}</b>
          </div>
          <div className="card stat">
            <span>Restore test</span>
            <b>{posture.restore_test.ok === null ? "not run" : posture.restore_test.ok ? "passed" : "failed"}</b>
          </div>
          <div className="card stat">
            <span>Alerts</span>
            <b>{posture.alerts.length}</b>
          </div>
          <div className="card stat">
            <span>Expiring in 30 days</span>
            <b>{posture.alerts.filter((item) => item.kind === "expiry").length}</b>
          </div>
        </section>
      )}
      {posture && posture.alerts.length > 0 && (
        <Banner kind="warn">
          {posture.alerts.slice(0, 4).map((item) => (
            <div key={`${item.kind}-${item.device ?? ""}-${item.detail}`}>
              {item.device ? `${item.device}: ` : ""}
              {item.detail}
            </div>
          ))}
        </Banner>
      )}
      <section className="grid stats">
        <div className="card stat"><span>Devices</span><b>{devices.length}</b></div>
        <div className="card stat"><span>Compliant</span><b>{counts.compliant ?? 0}</b></div>
        <div className="card stat"><span>Drift or findings</span><b>{(counts.drift ?? 0) + (counts.findings ?? 0)}</b></div>
        <div className="card stat"><span>Running jobs</span><b>{jobs.filter((job) => job.status === "running" || job.status === "queued").length}</b></div>
      </section>
      {devices.length === 0 ? (
        <Empty title="Nothing is managed yet">Add a device from Inventory, or import the example inventory after you replace the placeholders.</Empty>
      ) : (
        <div className="card">
          <table>
            <thead>
              <tr><th>System</th><th>Type</th><th>Setup</th><th>Health</th><th>Compliance</th><th>Expiry</th><th>Last backup</th><th>Schedule</th></tr>
            </thead>
            <tbody>
              {devices.map((device) => (
                <tr key={device.id}>
                  <td><strong>{device.name}</strong><div className="faint">{device.address}</div>{device.todo?.[0] && <div className="faint">{device.todo[0]}</div>}</td>
                  <td>{TYPE_LABEL[device.device_type] ?? device.device_type}{!device.backup_capable && <div className="faint">compliance only</div>}</td>
                  <td>{device.setup_status === "needs_setup" ? <Pill status="needs setup" /> : <Pill status="ready" />}</td>
                  <td>{device.health ? <Pill status={device.health.up ? "up" : "down"} /> : <span className="faint">not checked</span>}</td>
                  <td><Pill status={device.compliance_status} /></td>
                  <td>{device.expiry ? <span className={device.expiry.days <= 30 ? "pill warn" : "pill info"}>{device.expiry.days}d</span> : <span className="faint">none</span>}</td>
                  <td>{ago(device.last_backup_at)}</td>
                  <td className="mono">{device.schedule_enabled ? device.schedule_cron : "off"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

// The /isaac button (docs/adr/0033): one press scans the device's pending backup on the agent box and approves its
// baseline when the backup is intact. The page only starts it and shows the report; the agent box does the rest.
function useIsaac(watchId: string, enabled: boolean) {
  const [run, setRun] = useState<IsaacRun | null>(null)
  const [error, setError] = useState("")
  const [wired, setWired] = useState(false)
  const [shownId, setShownId] = useState(watchId)

  useEffect(() => {
    if (enabled) api<UiConfig>("/api/ui-config").then((cfg) => setWired(cfg.isaac_button)).catch(() => {})
  }, [enabled])

  useEffect(() => {
    setShownId(watchId)
    setRun(null)
    setError("")
    if (!enabled || !watchId) return
    let stop = false
    api<IsaacRun>(`/api/devices/${watchId}/isaac`)
      .then((next) => { if (!stop && next.status !== "none") setRun(next) })
      .catch(() => {})
    return () => { stop = true }
  }, [watchId, enabled])

  useEffect(() => {
    if (run?.status !== "running" || !shownId) return
    const timer = window.setInterval(() => {
      api<IsaacRun>(`/api/devices/${shownId}/isaac`).then(setRun).catch((err: Error) => setError(err.message))
    }, 2000)
    return () => window.clearInterval(timer)
  }, [run?.status, shownId])

  async function press(deviceId: string, backupId?: string) {
    setError("")
    setShownId(deviceId)
    try {
      const query = backupId ? `?backup_id=${encodeURIComponent(backupId)}` : ""
      setRun(await api<IsaacRun>(`/api/devices/${deviceId}/isaac${query}`, { method: "POST" }))
    } catch (err) {
      setRun(null)
      setError(err instanceof Error ? err.message : "the /isaac scan could not start")
    }
  }

  return { run, error, wired, press, close: () => setRun(null) }
}

// The /ana Analyse button (lab-automation-plan 0004, 0039): read-only Qwen4 root-cause analysis and solution.
function useAna(watchId: string, enabled: boolean) {
  const [run, setRun] = useState<AnaRun | null>(null)
  const [error, setError] = useState("")
  const [wired, setWired] = useState(false)
  const [shownId, setShownId] = useState(watchId)

  useEffect(() => {
    if (enabled) api<UiConfig>("/api/ui-config").then((cfg) => setWired(Boolean(cfg.ana_button ?? cfg.isaac_button))).catch(() => {})
  }, [enabled])

  useEffect(() => {
    setShownId(watchId)
    setRun(null)
    setError("")
    if (!enabled || !watchId) return
    let stop = false
    api<AnaRun>("/api/devices/" + watchId + "/ana")
      .then((next) => { if (!stop && next.status !== "none") setRun(next) })
      .catch(() => {})
    return () => { stop = true }
  }, [watchId, enabled])

  useEffect(() => {
    if (run?.status !== "running" || !shownId) return
    const timer = window.setInterval(() => {
      api<AnaRun>("/api/devices/" + shownId + "/ana").then(setRun).catch((err: Error) => setError(err.message))
    }, 2500)
    return () => window.clearInterval(timer)
  }, [run?.status, shownId])

  async function press(deviceId: string, hours = 24) {
    setError("")
    setShownId(deviceId)
    try {
      setRun(await api<AnaRun>("/api/devices/" + deviceId + "/ana?hours=" + hours, { method: "POST" }))
    } catch (err) {
      setRun(null)
      setError(err instanceof Error ? err.message : "the /ana analysis could not start")
    }
  }

  return { run, error, wired, press, close: () => setRun(null) }
}

function AnaButton({ deviceId, ana }: { deviceId: string; ana: ReturnType<typeof useAna> }) {
  const running = ana.run?.status === "running" && ana.run.device_id === deviceId
  return (
    <button className="btn-ghost" type="button" disabled={!deviceId || running} onClick={() => void ana.press(deviceId)}
      title="Run read-only /ana root-cause analysis and solution on the agent box (local Qwen4)">
      {running ? "Analysing…" : "Analyse"}
    </button>
  )
}

function AnaPanel({ run, onClose }: { run: AnaRun; onClose: () => void }) {
  const report = run.report
  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div className="spread">
        <h2>/ana Analyse: {run.device || report?.host || "device"}{run.hours ? " · last " + run.hours + "h" : ""}</h2>
        {run.status !== "running" && <button className="btn-ghost" type="button" onClick={onClose}>Close</button>}
      </div>
      {run.status === "running" && <Banner kind="warn">Running read-only /ana root-cause analysis on CT 107 with local Qwen4. This runs in the background; nothing is changed.</Banner>}
      {run.status === "error" && <Banner kind="bad">/ana did not finish: {run.error}</Banner>}
      {report && (
        <>
          <pre className="diff" style={{ whiteSpace: "pre-wrap", fontFamily: "inherit", lineHeight: 1.5, margin: "8px 0 10px" }}>{report.report}</pre>
          {report.allowlisted_hints && report.allowlisted_hints.length > 0 && (
            <p className="muted" style={{ fontSize: 12, margin: "4px 0" }}>
              Allowlisted Supervisor Chat actions (manual, read-only here): {report.allowlisted_hints.join(" · ")}
            </p>
          )}
          <p className="muted" style={{ fontSize: 12 }}>
            Evidence pack {report.pack_chars ?? "?"} chars · Qwen4 {report.llm_seconds ?? "?"} s · Read-only · Requested by {run.by}{run.finished_at ? ", finished " + ago(run.finished_at) : ""}.
          </p>
        </>
      )}
    </div>
  )
}

// With one version ticked in the Versions table the button scans that version; otherwise it scans the newest.
function IsaacButton({ deviceId, isaac, backupId, version }: { deviceId: string; isaac: ReturnType<typeof useIsaac>; backupId?: string; version?: number }) {
  const running = isaac.run?.status === "running" && isaac.run.device_id === deviceId
  return (
    <button className="btn-ghost" type="button" disabled={!deviceId || running} onClick={() => void isaac.press(deviceId, backupId)}
      title={backupId ? `Scan version ${version} on the agent box and approve its baseline if the backup is intact` : "Scan this device's newest backup on the agent box and approve its baseline if the backup is intact (tick one version to scan that one instead)"}>
      {running ? "Scanning…" : backupId && version ? `/isaac v${version}` : "/isaac"}
    </button>
  )
}

function IsaacFiles({ files, total, label }: { files: IsaacFile[]; total: number; label: string }) {
  if (files.length === 0) return null
  return (
    <div style={{ fontSize: 12, marginBottom: 8 }}>
      <strong>{label} ({total}):</strong>
      {files.map((file) => (
        <details key={file.path} className="files" open>
          <summary><span className={`pill ${file.category === "security" || file.category === "unclassified" ? "bad" : "warn"}`}>{file.category}</span> {file.path} <span className="muted">({file.change}){file.note ? ` · ${file.note}` : ""}</span></summary>
          {Object.entries(file.examples ?? {}).map(([category, lines]) => lines.length > 0 && (
            <pre key={category} className="diff">{`# ${category}\n${lines.join("\n")}`}</pre>
          ))}
        </details>
      ))}
    </div>
  )
}

function IsaacPanel({ run, onClose }: { run: IsaacRun; onClose: () => void }) {
  const report = run.report
  const approval = report?.approval
  const integrity = report?.integrity
  const kind: "ok" | "warn" | "bad" = run.status === "error" || (approval && approval.status.startsWith("refused_integrity")) ? "bad" : approval?.approved ? "ok" : "warn"
  return (
    <div className="card" style={{ marginBottom: 14 }}>
      <div className="spread">
        <h2>/isaac: {run.device || report?.device || "device"}{run.version ? ` · version ${run.version}` : ""}</h2>
        {run.status !== "running" && <button className="btn-ghost" type="button" onClick={onClose}>Close</button>}
      </div>
      {run.status === "running" && <Banner kind="warn">Scanning the stored backup on the agent box and reading HCMS's triage. This runs in the background; the result appears here.</Banner>}
      {run.status === "error" && <Banner kind="bad">The scan did not finish and nothing was approved: {run.error}</Banner>}
      {report && approval && (
        <>
          {report.narrative ? (
            <p style={{ margin: "8px 0 10px", lineHeight: 1.5 }}>{report.narrative}</p>
          ) : (
            report.summary.slice(0, 2).map((line) => <p key={line} style={{ margin: "6px 0" }}>{line}</p>)
          )}
          <div className="spread" style={{ gap: 8, flexWrap: "wrap", margin: "4px 0 10px", fontSize: 12 }}>
            <span className="muted">
              <Pill status={approval.approved ? "ok" : kind === "bad" ? "failed" : "warn"} /> {approval.text}
            </span>
            {report.version_verdict && <span className="muted">{report.version_verdict}</span>}
          </div>
          <div className="integrity-grid">
            <div><strong>Integrity:</strong> <Pill status={integrity?.ok ? "ok" : "failed"} /></div>
            <div><strong>Hash ok:</strong> <Pill status={integrity?.hash_ok ? "ok" : "failed"} /></div>
            <div><strong>Archive readable:</strong> <Pill status={integrity?.archive_readable ? "ok" : "failed"} /></div>
            <div><strong>Files:</strong> {integrity?.files_found ?? "—"} / {integrity?.files_expected ?? "—"}</div>
            <div><strong>Backup ID:</strong> <span className="mono">{report.backup_id || "—"}</span></div>
            <div><strong>Attribution:</strong> {report.verdict}</div>
          </div>
          {integrity?.unavailable && <p className="muted">The integrity check did not run: {integrity.unavailable}</p>}
          {report.triage && (
            <>
              <p className="muted">HCMS triage: {report.triage.verdict} · {report.triage.reason} · {Object.entries(report.triage.counts).map(([key, value]) => `${key}: ${value}`).join(" · ") || "no changes"}</p>
              <IsaacFiles files={report.triage.security} total={report.triage.security_total} label="Security-relevant changes" />
              <IsaacFiles files={report.triage.other} total={report.triage.other_total} label="Other changes" />
            </>
          )}
          {report.evidence.length > 0 && (
            <ul style={{ margin: "4px 0 8px 18px", padding: 0, fontSize: 12 }}>{report.evidence.map((line, idx) => <li key={`${idx}-${line.slice(0, 16)}`}>{line}</li>)}</ul>
          )}
          <p className="muted" style={{ fontSize: 12 }}>
            {approval.triage_hash ? <>Approval bound to triage hash <span className="mono">{approval.triage_hash.slice(0, 16)}</span>, logged here and on the agent box. </> : null}
            Pressed by {approval.by || run.by}{run.finished_at ? `, finished ${ago(run.finished_at)}` : ""}.
          </p>
        </>
      )}
    </div>
  )
}

export function BackupsPage() {
  const { me } = useShell()
  const [devices, setDevices] = useState<Device[]>([])
  const [type, setType] = useState("all")
  const [deviceId, setDeviceId] = useState("")
  const [backups, setBackups] = useState<Backup[]>([])
  const [selected, setSelected] = useState<string[]>([])
  const pickedBackup = selected.length === 1 ? backups.find((item) => item.id === selected[0]) : undefined
  const [diff, setDiff] = useState<DiffEntry[] | null>(null)
  const [scope, setScope] = useState("rsc")
  const [restoreId, setRestoreId] = useState("")
  const [plan, setPlan] = useState<Job | null>(null)
  const [phrase, setPhrase] = useState("")
  const [ack, setAck] = useState(false)
  const [includeCerts, setIncludeCerts] = useState(false)
  const [busy, setBusy] = useState("")
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const [triage, setTriage] = useState<TriageReport | null>(null)
  const isaac = useIsaac(deviceId, me.role === "admin")
  const ana = useAna(deviceId, me.role === "admin")

  const ofType = (type === "all" ? devices : devices.filter((device) => device.device_type === type))
    .slice()
    .sort((a, b) => a.name.localeCompare(b.name))
  const device = devices.find((item) => item.id === deviceId)
  const scopeType = device?.device_type || (type === "all" ? "" : type)

  useEffect(() => {
    api<Device[]>("/api/devices").then(setDevices).catch((err: Error) => setError(err.message))
  }, [])

  useEffect(() => {
    const scopes = SCOPES[scopeType] ?? []
    const firstScope = scopes[0]
    if (firstScope) setScope(firstScope.id)
  }, [scopeType])

  useEffect(() => {
    const matches = (type === "all" ? devices : devices.filter((item) => item.device_type === type))
    const first = matches[0]
    if (first && !matches.some((item) => item.id === deviceId)) setDeviceId(first.id)
  }, [type, devices, deviceId])

  useEffect(() => {
    if (!deviceId) return
    api<Backup[]>(`/api/devices/${deviceId}/backups`)
      .then((rows) => {
        setBackups(rows)
        setSelected([])
        setDiff(null)
        setPlan(null)
        setTriage(null)
      })
      .catch((err: Error) => setError(err.message))
  }, [deviceId])

  async function backupNow() {
    setBusy("backup")
    setError("")
    try {
      const queued = await api<Job>(`/api/devices/${deviceId}/backup`, { method: "POST", body: JSON.stringify({}) })
      const done = await waitJob(queued.id)
      if (done.status !== "succeeded") throw new Error(done.message)
      setNotice(`Stored version ${String(done.result.version ?? "")}.`)
      setBackups(await api<Backup[]>(`/api/devices/${deviceId}/backups`))
    } catch (err) {
      setError(err instanceof Error ? err.message : "backup failed")
    } finally {
      setBusy("")
    }
  }

  function toggle(id: string) {
    setSelected((current) => {
      if (current.includes(id)) return current.filter((item) => item !== id)
      return [...current, id].slice(-2)
    })
  }

  async function compare() {
    if (selected.length !== 2) return
    setError("")
    const body = await api<{ diffs: DiffEntry[] }>("/api/backups/diff", {
      method: "POST",
      body: JSON.stringify({ left_id: selected[0], right_id: selected[1] }),
    })
    setDiff(body.diffs)
  }

  async function dryRun() {
    if (!restoreId) return
    setBusy("plan")
    setError("")
    setPlan(null)
    try {
      const options: Record<string, unknown> = {}
      if (includeCerts) options.include_certs = true
      const queued = await api<Job>(`/api/devices/${deviceId}/restore`, {
        method: "POST",
        body: JSON.stringify({ backup_id: restoreId, scope, options }),
      })
      const done = await waitJob(queued.id)
      if (done.status !== "succeeded") throw new Error(done.message)
      setPlan(done)
      setPhrase("")
    } catch (err) {
      setError(err instanceof Error ? err.message : "dry-run failed")
    } finally {
      setBusy("")
    }
  }

  async function confirm() {
    if (!plan) return
    setBusy("confirm")
    setError("")
    try {
      const queued = await api<Job>(`/api/devices/${deviceId}/restore/confirm`, {
        method: "POST",
        body: JSON.stringify({ plan_job_id: plan.id, confirm_text: phrase, acknowledge_reboot: ack }),
      })
      const done = await waitJob(queued.id)
      if (done.status !== "succeeded") throw new Error(done.message || "restore failed")
      setNotice(done.message)
      setPlan(null)
      setBackups(await api<Backup[]>(`/api/devices/${deviceId}/backups`))
    } catch (err) {
      setError(err instanceof Error ? err.message : "restore failed")
    } finally {
      setBusy("")
    }
  }

  async function runTriage(id: string) {
    setError("")
    setTriage(null)
    try {
      setTriage(await api<TriageReport>(`/api/backups/${id}/triage`))
    } catch (err) {
      setError(err instanceof Error ? err.message : "triage failed")
    }
  }

  async function approve(id: string) {
    setError("")
    try {
      await api(`/api/backups/${id}/baseline`, { method: "POST" })
      setBackups(await api<Backup[]>(`/api/devices/${deviceId}/backups`))
      setNotice("Baseline updated. The next compliance run compares against this backup.")
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not approve the baseline")
    }
  }

  const planResult = plan?.result ?? {}
  const checks = (planResult.checks as Check[] | undefined) ?? []
  const planDiffs = (planResult.diffs as DiffEntry[] | undefined) ?? []
  const warnings = (planResult.warnings as string[] | undefined) ?? []
  const runbook = typeof planResult.runbook === "string" ? planResult.runbook : ""
  const executable = Boolean(planResult.executable)
  const expected = typeof planResult.confirm_phrase === "string" ? planResult.confirm_phrase : ""

  return (
    <>
      <header className="top">
        <div>
          <h1>Backups</h1>
          <p className="lede">Pick a family, then an instance. Backup now stores a version. Restore always starts as a dry-run.</p>
        </div>
        <div className="row">
          {me.role === "admin" && isaac.wired && <IsaacButton deviceId={deviceId} isaac={isaac} backupId={pickedBackup?.id} version={pickedBackup?.version} />}
          {me.role === "admin" && ana.wired && <AnaButton deviceId={deviceId} ana={ana} />}
          <button className="btn" type="button" disabled={!deviceId || busy === "backup" || me.role === "viewer"} onClick={() => void backupNow()}>
            {busy === "backup" ? "Backing up…" : "Backup now"}
          </button>
        </div>
      </header>
      {isaac.error && <Banner kind="bad">{isaac.error}</Banner>}
      {isaac.run && isaac.run.device_id === deviceId && <IsaacPanel run={isaac.run} onClose={isaac.close} />}
      {ana.error && <Banner kind="bad">{ana.error}</Banner>}
      {ana.run && ana.run.device_id === deviceId && <AnaPanel run={ana.run} onClose={ana.close} />}
      {error && <Banner kind="bad">{error}</Banner>}
      {notice && <Banner kind="ok">{notice}</Banner>}
      <div className="card" style={{ marginBottom: 14 }}>
        <div className="row">
          <label className="field">Family
            <select value={type} onChange={(event) => setType(event.target.value)}>
              <option value="all">All families</option>
              {TYPE_ORDER.map((item) => <option key={item} value={item}>{TYPE_LABEL[item]}</option>)}
            </select>
          </label>
          <label className="field">Instance
            <select value={deviceId} onChange={(event) => setDeviceId(event.target.value)}>
              {ofType.length === 0 && <option value="">No instances</option>}
              {ofType.map((item) => <option key={item.id} value={item.id}>{item.name}</option>)}
            </select>
          </label>
          {device && <span className="muted">{device.address}:{device.port}</span>}
        </div>
      </div>
      {backups.length === 0 ? (
        <Empty title="No backups for this instance">Take one with Backup now. A scheduled run uses the cron on the device.</Empty>
      ) : (
        <div className="card" style={{ marginBottom: 14 }}>
          <div className="spread">
            <h2>Versions</h2>
            <button className="btn-ghost" type="button" disabled={selected.length !== 2} onClick={() => void compare()}>Compare selected</button>
          </div>
          <table>
            <thead>
              <tr><th></th><th>Version</th><th>When</th><th>Size</th><th>Hash</th><th>Reason</th><th></th></tr>
            </thead>
            <tbody>
              {backups.map((backup) => (
                <tr key={backup.id} className={restoreId === backup.id ? "on" : ""}>
                  <td><input type="checkbox" checked={selected.includes(backup.id)} onChange={() => toggle(backup.id)} aria-label={`select version ${backup.version}`} /></td>
                  <td>{backup.version}{backup.approved && <span className="pill accent">baseline</span>}</td>
                  <td>{ago(backup.created_at)}</td>
                  <td>{formatBytes(backup.size_bytes)}</td>
                  <td className="hash" title={backup.content_hash}>{shortHash(backup.content_hash)}</td>
                  <td>{backup.reason}{backup.sensitive ? " · sensitive" : ""}{backup.metadata?.auto_baseline ? " · auto-baseline" : ""}</td>
                  <td className="row">
                    {(!backup.sensitive || me.role === "admin") && (
                      <a className="btn-ghost" href={`/api/backups/${backup.id}/download`} download title={me.role === "admin" ? "Download every file as a zip" : "Download as a zip (secret files are admin-only and left out)"}>Download</a>
                    )}
                    {(!backup.sensitive || me.role === "admin") && backup.files.length > 0 && (
                      <details className="files">
                        <summary>Files ({backup.files.length})</summary>
                        {backup.files.map((file) => (
                          (file.secret && me.role !== "admin")
                            ? <div key={file.path} className="muted">{file.path} · secret</div>
                            : <div key={file.path}><a href={`/api/backups/${backup.id}/files/${file.path.split("/").map(encodeURIComponent).join("/")}`} download>{file.path}</a> <span className="muted">{formatBytes(file.size)}</span></div>
                        ))}
                      </details>
                    )}
                    <button className="btn-ghost" type="button" onClick={() => { setRestoreId(backup.id); setPlan(null) }}>Use for restore</button>
                    {!backup.approved && !backup.sensitive && <button className="btn-ghost" type="button" onClick={() => void runTriage(backup.id)} title="Classify each change against the approved baseline">Triage vs baseline</button>}
                    {me.role === "admin" && <button className="btn-ghost" type="button" onClick={() => void approve(backup.id)}>Approve baseline</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {triage && (
        <div className="card" style={{ marginBottom: 14 }}>
          <div className="spread">
            <h2>Baseline triage: version {triage.version} vs {triage.baseline_version ?? "no baseline"}</h2>
            <div className="row">
              <button className="btn-ghost" type="button" onClick={() => setTriage(null)}>Close</button>
            </div>
          </div>
          <Banner kind={triage.verdict === "agent_approvable" ? "ok" : "warn"}>
            {triage.verdict === "agent_approvable" ? "An agent may approve this (volatile or config changes only). " : "Needs an admin. "}{triage.reason}
          </Banner>
          <p className="muted">{Object.entries(triage.counts).map(([key, value]) => `${key}: ${value}`).join(" · ") || "no changes"}</p>
          {triage.files.map((file) => (
            <details key={file.path} className="files">
              <summary><span className={`pill ${file.category === "security" || file.category === "unclassified" ? "bad" : file.category === "config" ? "warn" : "ok"}`}>{file.category}</span> {file.path} <span className="muted">({file.change}){file.note ? ` · ${file.note}` : ""}</span></summary>
              {Object.entries(file.examples ?? {}).map(([category, lines]) => lines.length > 0 && (
                <pre key={category} className="diff">{`# ${category}\n${lines.join("\n")}`}</pre>
              ))}
            </details>
          ))}
        </div>
      )}
      {diff && (
        <div className="card" style={{ marginBottom: 14 }}>
          <h2>Diff</h2>
          {diff.length === 0 ? <p className="muted">Those two versions match.</p> : diff.map((entry) => (
            <div key={entry.path} style={{ marginBottom: 12 }}>
              <div className="mono">{entry.path}</div>
              <DiffView diff={entry.diff} />
            </div>
          ))}
        </div>
      )}
      <div className="card">
        <h2>Restore</h2>
        {!restoreId && <p className="muted">Choose a version with “Use for restore”.</p>}
        {restoreId && (
          <>
            <div className="row">
              {(SCOPES[scopeType] ?? []).map((item) => (
                <label key={item.id} className="row"><input type="radio" name="scope" checked={scope === item.id} onChange={() => setScope(item.id)} />{item.label}</label>
              ))}
              {scopeType === "unbound" && <label className="row"><input type="checkbox" checked={includeCerts} onChange={(event) => setIncludeCerts(event.target.checked)} />Include certificates</label>}
              <button className="btn" type="button" disabled={busy === "plan" || me.role === "viewer"} onClick={() => void dryRun()}>
                {busy === "plan" ? "Running dry-run…" : "Dry-run"}
              </button>
            </div>
            <p className="muted">{(SCOPES[scopeType] ?? []).find((item) => item.id === scope)?.note}</p>
          </>
        )}
        {plan && (
          <div style={{ marginTop: 12 }}>
            <p><strong>{String(planResult.summary ?? plan.message)}</strong></p>
            {warnings.map((warning) => <p key={warning} className="callout">{warning}</p>)}
            <div className="checks">
              {checks.map((check) => (
                <div key={check.name} className="check">
                  <span>{check.name}</span>
                  <Pill status={check.ok ? "ok" : "failed"} />
                </div>
              ))}
            </div>
            {checks.map((check) => <p key={`${check.name}-d`} className="faint">{check.detail}</p>)}
            {planDiffs.map((entry) => (
              <div key={entry.path} style={{ marginTop: 10 }}>
                <div className="mono">{entry.path}</div>
                <DiffView diff={entry.diff} />
              </div>
            ))}
            {runbook && <pre className="runbook">{runbook}</pre>}
            {executable && me.role === "admin" && (
              <div className="grid" style={{ marginTop: 12 }}>
                {Boolean(planResult.requires_reboot_ack) && (
                  <label className="row"><input type="checkbox" checked={ack} onChange={(event) => setAck(event.target.checked)} />This will reboot the device</label>
                )}
                <label className="field">Type {expected} to confirm
                  <input value={phrase} onChange={(event) => setPhrase(event.target.value)} autoComplete="off" />
                </label>
                <button className="btn-danger" type="button" disabled={phrase !== expected || busy === "confirm" || (Boolean(planResult.requires_reboot_ack) && !ack)} onClick={() => void confirm()}>
                  {busy === "confirm" ? "Applying…" : "Confirm restore"}
                </button>
              </div>
            )}
            {executable && me.role !== "admin" && <Banner kind="warn">An admin has to type the confirmation. Operators can run the dry-run.</Banner>}
            {!executable && <Banner kind="warn">This restore will not be executed. Read the runbook and do the console steps yourself.</Banner>}
          </div>
        )}
      </div>
    </>
  )
}

function AptBadges({ apt }: { apt?: AptStatus | null }) {
  if (!apt) return null
  const kept = apt.kept_back ?? []
  const held = apt.held ?? []
  const services = apt.needrestart?.services ?? []
  return (
    <div className="row" style={{ gap: 4, marginTop: 4 }}>
      {apt.reboot_required && <span className="pill bad" title={[...(apt.reboot_pkgs ?? []), apt.needrestart?.kernel_pending ? `kernel ${apt.needrestart.kernel_running ?? "?"} → ${apt.needrestart.kernel_expected ?? "?"}` : ""].filter(Boolean).join(", ") || "reboot-required is set"}>reboot pending</span>}
      {kept.length > 0 && <span className="pill warn" title={kept.join(", ")}>{kept.length} kept back</span>}
      {held.length > 0 && <span className="pill" title={held.join(", ")}>{held.length} on hold</span>}
      {services.length > 0 && <span className="pill" title={services.join(", ")}>{services.length} svc restart</span>}
    </div>
  )
}

export function CompliancePage() {
  const { me } = useShell()
  const [devices, setDevices] = useState<Device[]>([])
  const [rows, setRows] = useState<ComplianceRow[]>([])
  const isaac = useIsaac("", me.role === "admin")
  const ana = useAna("", me.role === "admin")
  const [picked, setPicked] = useState<string[]>([])
  const [plan, setPlan] = useState<Job | null>(null)
  const [phrase, setPhrase] = useState("")
  const [confirmNote, setConfirmNote] = useState("")
  const [error, setError] = useState("")
  const [notice, setNotice] = useState("")
  const [busy, setBusy] = useState("")

  async function reload() {
    const [nextDevices, nextRows] = await Promise.all([
      api<Device[]>("/api/devices"),
      api<ComplianceRow[]>("/api/compliance"),
    ])
    setDevices(nextDevices)
    setRows(nextRows)
  }

  useEffect(() => {
    reload().catch((err: Error) => setError(err.message))
  }, [])

  const byDevice = useMemo(() => new Map(rows.map((row) => [row.device_id, row])), [rows])

  // Top buttons act on the ticked servers, or on every server when none is ticked (compliance tab layout, 2026-12-24).
  const targets = picked.length ? devices.filter((device) => picked.includes(device.id)) : devices
  const scopeLabel = picked.length ? `${picked.length} selected` : "all"

  async function scanTargets() {
    const list = targets
    if (list.length === 0) return
    setBusy("scan")
    setError("")
    setNotice("")
    const failed: string[] = []
    for (const device of list) {
      try {
        const queued = await api<Job>(`/api/devices/${device.id}/compliance`, { method: "POST" })
        const done = await waitJob(queued.id)
        if (done.status !== "succeeded") failed.push(`${device.name}: ${done.message}`)
      } catch (err) {
        failed.push(`${device.name}: ${err instanceof Error ? err.message : "scan failed"}`)
      }
    }
    try {
      await reload()
    } catch (err) {
      failed.push(err instanceof Error ? err.message : "reload failed")
    }
    if (failed.length) setError(`${failed.length} of ${list.length} scan(s) failed: ${failed.join("; ")}`)
    else setNotice(`Scanned ${list.length} server(s): ${list.map((device) => device.name).join(", ")}.`)
    setBusy("")
  }

  async function analyseTargets() {
    const list = targets
    if (list.length === 0) return
    setBusy("ana")
    setNotice("")
    for (const device of list) await ana.press(device.id)
    setNotice(`Analyse started for ${list.length} server(s): ${list.map((device) => device.name).join(", ")}.${list.length > 1 ? " The panel shows the last one started." : ""}`)
    setBusy("")
  }

  async function isaacTargets() {
    const list = targets
    if (list.length === 0) return
    setBusy("isaac")
    setNotice("")
    for (const device of list) await isaac.press(device.id)
    setNotice(`/isaac started for ${list.length} server(s): ${list.map((device) => device.name).join(", ")}.${list.length > 1 ? " The panel shows the last one started." : ""}`)
    setBusy("")
  }

  async function dryRun() {
    setBusy("plan")
    setError("")
    try {
      const queued = await api<Job>("/api/upgrades", { method: "POST", body: JSON.stringify({ device_ids: picked }) })
      setLive({ id: queued.id, title: "Dry-run" })
      const done = await waitJob(queued.id)
      if (!Array.isArray(done.result?.steps)) throw new Error(done.message)
      setPlan(done)
      if (done.status !== "succeeded") setError(done.message)
    } catch (err) {
      setError(err instanceof Error ? err.message : "dry-run failed")
    } finally {
      setBusy("")
    }
  }

  async function confirm() {
    if (!plan) return
    if (!confirmationMatches(phrase, expected)) {
      const note = expected ? `Nothing was sent. Typed text is ${phrase.trim() || "(empty)"}. Type ${expected} to confirm the upgrade.` : "Nothing was sent. The dry-run did not return a confirmation phrase."
      setConfirmNote(note)
      setError(note)
      return
    }
    setConfirmNote("")
    setBusy("confirm")
    setError("")
    try {
      const queued = await api<Job>("/api/upgrades/confirm", {
        method: "POST",
        body: JSON.stringify({ plan_job_id: plan.id, confirm_text: expected }),
      })
      setLive({ id: queued.id, title: "Upgrade" })
      setPlan(null)
      const done = await waitJob(queued.id, 12000)   // up to ~2 h: one server at a time
      setNotice(done.message)
      setPlan(null)
      if (done.status !== "succeeded") setError(done.message)
    } catch (err) {
      setError(err instanceof Error ? err.message : "upgrade failed")
    } finally {
      setBusy("")
    }
  }

  const [live, setLive] = useState<{ id: string; title: string } | null>(null)
  const expected = typeof plan?.result.confirm_phrase === "string" ? plan.result.confirm_phrase : ""
  const steps = (plan?.result.steps as { device: string; pre_health_ok?: boolean; pre_health?: string; ok?: boolean; reason?: string; skipped?: boolean }[] | undefined) ?? []
  const failedSteps = steps.filter((step) => !step.ok)

  return (
    <>
      <header className="top">
        <div>
          <h1>Compliance and upgrades</h1>
          <p className="lede">Pending updates, drift from the approved baseline, and a short security baseline per device type. Upgrades go one node at a time.</p>
        </div>
      </header>
      {error && <Banner kind="bad">{error}</Banner>}
      {notice && <Banner kind="ok">{notice}</Banner>}
      {isaac.error && <Banner kind="bad">{isaac.error}</Banner>}
      {isaac.run && <IsaacPanel run={isaac.run} onClose={isaac.close} />}
      {ana.error && <Banner kind="bad">{ana.error}</Banner>}
      {ana.run && <AnaPanel run={ana.run} onClose={ana.close} />}
      {devices.length > 0 && (
        <div className="card" style={{ marginBottom: 14 }}>
          <div className="row">
            <button className="btn" type="button" disabled={me.role === "viewer" || busy !== ""} onClick={() => void scanTargets()}>
              {busy === "scan" ? "Scanning…" : `Scan (${scopeLabel})`}
            </button>
            {me.role === "admin" && ana.wired && (
              <button className="btn-ghost" type="button" disabled={busy !== ""} onClick={() => void analyseTargets()}
                title="Read-only /ana root-cause analysis for the ticked servers, or every server when none is ticked">
                {busy === "ana" ? "Starting…" : `Analyse (${scopeLabel})`}
              </button>
            )}
            {me.role === "admin" && isaac.wired && (
              <button className="btn-ghost" type="button" disabled={busy !== ""} onClick={() => void isaacTargets()}
                title="Scan the newest backup of the ticked servers (or every server when none is ticked) on the agent box and approve its baseline if the backup is intact">
                {busy === "isaac" ? "Starting…" : `/isaac (${scopeLabel})`}
              </button>
            )}
            <span className="faint">{picked.length ? `${picked.length} ticked` : "None ticked: the buttons run on every server"}</span>
          </div>
        </div>
      )}
      {devices.length === 0 ? <Empty title="No devices">Inventory is empty, so there is nothing to check.</Empty> : (
        <div className="card" style={{ marginBottom: 14 }}>
          <table>
            <thead><tr><th><input type="checkbox" checked={devices.length > 0 && picked.length === devices.length} onChange={() => setPicked(picked.length === devices.length ? [] : devices.map((device) => device.id))} aria-label="select all servers" /></th><th>Server</th><th>Status</th><th>Updates</th><th>Findings</th></tr></thead>
            <tbody>
              {devices.map((device) => {
                const row = byDevice.get(device.id)
                const failed = row?.findings.filter((item) => !item.passed) ?? []
                return (
                  <tr key={device.id}>
                    <td><input type="checkbox" checked={picked.includes(device.id)} onChange={() => setPicked((current) => current.includes(device.id) ? current.filter((id) => id !== device.id) : [...current, device.id])} aria-label={`select ${device.name}`} /></td>
                    <td><strong>{device.name}</strong><div className="faint">{TYPE_LABEL[device.device_type]}</div></td>
                    <td><Pill status={row?.status ?? "unknown"} /></td>
                    <td>{row?.updates_pending ?? "—"}<AptBadges apt={device.apt} /></td>
                    <td>{failed.length === 0 ? "—" : failed.map((item) => item.title).join(", ")}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      <div className="card">
        <h2>Upgrade</h2>
        <p className="muted">DNS resolvers and domain controllers are updated serially. A failed health check stops the rollout before that device is changed.</p>
        <button className="btn" type="button" disabled={picked.length === 0 || me.role === "viewer" || busy === "plan"} onClick={() => void dryRun()}>
          {busy === "plan" ? "Dry-run…" : "Dry-run upgrade"}
        </button>
        {live && <JobProgress key={live.id} jobId={live.id} title={live.title} />}
        {plan && (
          <div style={{ marginTop: 12 }}>
            {((plan.result.warnings as string[] | undefined) ?? []).map((warning) => <p key={warning} className="callout">{warning}</p>)}
            {failedSteps.length > 0 && (
              <Banner kind="bad">
                {`${failedSteps.length} of ${steps.length} server(s) failed the dry-run. Fix them or untick them, then run the dry-run again; the upgrade cannot be confirmed until every selected server passes.`}
              </Banner>
            )}
            {steps.map((step) => (
              <div key={step.device} className="check">
                <span><Pill status={step.skipped ? "skipped" : step.ok ? "ok" : "failed"} /> {step.device}</span>
                <span className={step.ok ? "faint" : ""}>
                  {step.skipped ? step.reason : step.ok ? "dry-run ok, pre-check ok" : `failed: ${step.reason || step.pre_health || "no detail"}`}
                </span>
              </div>
            ))}
            {Boolean(plan.result.executable) && me.role === "admin" && (
              <div className="grid" style={{ marginTop: 12 }}>
                <label className="field">Type {expected}
                  <input
                    value={phrase}
                    onChange={(event) => setPhrase(event.target.value)}
                    onKeyDown={(event) => { if (event.key === "Enter") { event.preventDefault(); void confirm() } }}
                    autoComplete="off"
                  />
                </label>
                {phrase.trim() !== "" && !confirmationMatches(phrase, expected) && (
                  <p className="callout">Typed text is {phrase.trim()}. It must be {expected}.</p>
                )}
                <button className="btn-danger" type="button" disabled={busy === "confirm"} onClick={() => void confirm()}>Confirm upgrade</button>
                {confirmNote && <p className="callout">{confirmNote}</p>}
              </div>
            )}
            {me.role !== "admin" && <Banner kind="warn">Only an admin can confirm an upgrade.</Banner>}
          </div>
        )}
      </div>
    </>
  )
}

export function DevicesPage() {
  const { me } = useShell()
  const [devices, setDevices] = useState<Device[] | null>(null)
  const [error, setError] = useState("")
  const [form, setForm] = useState({ name: "", device_type: "unbound", address: "", port: "", secret_ref: "env:HCMS_SECRET_", schedule_cron: "0 3 * * *", schedule_enabled: false })

  async function reload() {
    setDevices(await api<Device[]>("/api/devices"))
  }
  useEffect(() => {
    reload().catch((err: Error) => setError(err.message))
  }, [])

  async function create(event: FormEvent) {
    event.preventDefault()
    setError("")
    try {
      await api("/api/devices", {
        method: "POST",
        body: JSON.stringify({
          name: form.name,
          device_type: form.device_type,
          address: form.address,
          port: form.port ? Number(form.port) : null,
          secret_ref: form.secret_ref,
          schedule_cron: form.schedule_cron || null,
          schedule_enabled: form.schedule_enabled,
          metadata: { simulate: me.mode === "simulate" },
        }),
      })
      setForm({ ...form, name: "", address: "" })
      await reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not add the device")
    }
  }

  async function remove(id: string) {
    setError("")
    try {
      await api(`/api/devices/${id}`, { method: "DELETE" })
      await reload()
    } catch (err) {
      setError(err instanceof Error ? err.message : "could not remove the device")
    }
  }

  return (
    <>
      <header className="top">
        <div>
          <h1>Inventory</h1>
          <p className="lede">Addresses and secret references only. The secret value lives in an environment variable or the secrets file on this node.</p>
        </div>
      </header>
      {error && <Banner kind="bad">{error}</Banner>}
      {devices && devices.length === 0 && <Empty title="No devices">Add the first one below, or import inventory.example.yaml from an admin session.</Empty>}
      {devices && devices.length > 0 && (
        <div className="card" style={{ marginBottom: 14 }}>
          <table>
            <thead><tr><th>Name</th><th>Type</th><th>Address</th><th>Secret ref</th><th></th></tr></thead>
            <tbody>
              {devices.map((device) => (
                <tr key={device.id}>
                  <td>{device.name}</td>
                  <td>{TYPE_LABEL[device.device_type]}</td>
                  <td className="mono">{device.address}:{device.port}</td>
                  <td className="mono">{device.secret_ref}</td>
                  <td>{me.role === "admin" && <button className="btn-ghost" type="button" onClick={() => void remove(device.id)}>Remove</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {me.role === "admin" ? (
        <form className="card" onSubmit={(event) => void create(event)}>
          <h2>Add a device</h2>
          <div className="row">
            <label className="field">Name<input value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} required /></label>
            <label className="field">Type
              <select value={form.device_type} onChange={(event) => setForm({ ...form, device_type: event.target.value })}>
                {TYPE_ORDER.map((item) => <option key={item} value={item}>{TYPE_LABEL[item]}</option>)}
              </select>
            </label>
            <label className="field">Address<input value={form.address} onChange={(event) => setForm({ ...form, address: event.target.value })} placeholder="host.example.invalid" required /></label>
            <label className="field">Port<input value={form.port} onChange={(event) => setForm({ ...form, port: event.target.value })} placeholder="default" /></label>
            <label className="field">Secret ref<input value={form.secret_ref} onChange={(event) => setForm({ ...form, secret_ref: event.target.value })} required /></label>
            <label className="field">Cron<input value={form.schedule_cron} onChange={(event) => setForm({ ...form, schedule_cron: event.target.value })} /></label>
            <label className="row"><input type="checkbox" checked={form.schedule_enabled} onChange={(event) => setForm({ ...form, schedule_enabled: event.target.checked })} />Schedule enabled</label>
          </div>
          <button className="btn" type="submit" style={{ marginTop: 12 }}>Add device</button>
        </form>
      ) : <Banner>Only an admin can change inventory.</Banner>}
    </>
  )
}

export function JobsPage() {
  const [jobs, setJobs] = useState<Job[] | null>(null)
  const [logs, setLogs] = useState<LogRow[]>([])
  const [current, setCurrent] = useState<string>("")
  const [error, setError] = useState("")

  async function load() {
    setJobs(await api<Job[]>("/api/jobs?limit=40"))
  }
  useEffect(() => {
    load().catch((err: Error) => setError(err.message))
    const timer = window.setInterval(() => { void load().catch(() => undefined) }, 3000)
    return () => window.clearInterval(timer)
  }, [])

  async function open(id: string) {
    setCurrent(id)
    setLogs(await api<LogRow[]>(`/api/jobs/${id}/logs`))
  }

  return (
    <>
      <header className="top"><div><h1>Jobs</h1><p className="lede">Long work runs here, one at a time, and keeps its log.</p></div></header>
      {error && <Banner kind="bad">{error}</Banner>}
      {!jobs ? <p className="muted">Loading jobs…</p> : jobs.length === 0 ? <Empty title="No jobs yet">Backups, scans, and restores show up here.</Empty> : (
        <div className="card">
          <table>
            <thead><tr><th>When</th><th>Kind</th><th>Status</th><th>Progress</th><th>Message</th></tr></thead>
            <tbody>
              {jobs.map((job) => (
                <tr key={job.id} className="pick" onClick={() => void open(job.id)}>
                  <td>{ago(job.created_at)}<div className="faint">{job.created_by}</div></td>
                  <td>{job.kind}</td>
                  <td><Pill status={job.status} /></td>
                  <td style={{ minWidth: 120 }}><div className="bar"><i style={{ width: `${job.progress}%` }} /></div></td>
                  <td>{job.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {current && (
        <div className="card" style={{ marginTop: 14 }}>
          <h2>Log</h2>
          {logs.length === 0 ? <p className="muted">No log lines.</p> : logs.map((line) => (
            <div key={line.id} className="check"><span className="mono">{line.message}</span><span className="faint">{line.level}</span></div>
          ))}
        </div>
      )}
    </>
  )
}

export function AuditPage() {
  const [rows, setRows] = useState<AuditRow[] | null>(null)
  const [error, setError] = useState("")
  useEffect(() => {
    api<AuditRow[]>("/api/audit").then(setRows).catch((err: Error) => setError(err.message))
  }, [])
  if (error) return <Banner kind="bad">{error}</Banner>
  if (!rows) return <p className="muted">Loading the audit log…</p>
  return (
    <>
      <header className="top"><div><h1>Audit</h1><p className="lede">Who asked for a backup, a dry-run, a confirmation, or an inventory change.</p></div></header>
      {rows.length === 0 ? <Empty title="No audit events">Actions start appearing after the first sign-in and the first job.</Empty> : (
        <div className="card">
          <table>
            <thead><tr><th>When</th><th>Actor</th><th>Action</th><th>Target</th></tr></thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.id}>
                  <td>{ago(row.created_at)}</td>
                  <td>{row.actor}</td>
                  <td className="mono">{row.action}</td>
                  <td className="faint">{row.target_type} {row.target_id.slice(0, 8)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
