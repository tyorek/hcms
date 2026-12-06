import { useEffect, useState } from "react"
import { NavLink, Navigate, Outlet, Route, Routes, useNavigate } from "react-router-dom"
import { api } from "./api"
import { AuditPage, BackupsPage, CompliancePage, DashboardPage, DevicesPage, JobsPage, LoginPage } from "./pages"
import type { Me, ShellContext } from "./types"

const LINKS = [
  ["/", "Overview"],
  ["/backups", "Backups"],
  ["/compliance", "Compliance"],
  ["/devices", "Inventory"],
  ["/jobs", "Jobs"],
  ["/audit", "Audit"],
]

function Shell() {
  const navigate = useNavigate()
  const [me, setMe] = useState<Me | null>(null)
  const [open, setOpen] = useState(false)
  const [error, setError] = useState("")

  useEffect(() => {
    api<Me>("/api/auth/me")
      .then(setMe)
      .catch(() => navigate("/login"))
  }, [navigate])

  async function logout() {
    await api("/api/auth/logout", { method: "POST" })
    navigate("/login")
  }

  if (!me) return <p className="main muted">Checking the session…</p>

  return (
    <div className="app">
      <aside className={open ? "nav open" : "nav"}>
        <div className="brand">
          <div className="mark" aria-hidden="true"><i /><i /><i /><i /></div>
          <div>
            <strong>HCMS</strong>
            <span>Homelab config</span>
          </div>
        </div>
        <nav>
          {LINKS.map(([to, label]) => (
            <NavLink key={to} to={to} end={to === "/"} onClick={() => setOpen(false)} className={({ isActive }) => (isActive ? "active" : "")}>
              {label}
            </NavLink>
          ))}
        </nav>
        <div className="nav-foot">
          <div className="who">
            <span>{me.username}</span>
            <span className="pill accent">{me.role}</span>
          </div>
          <button className="btn-ghost" type="button" onClick={() => void logout()}>Sign out</button>
          <p>Write credentials stay on this node. Restores and upgrades wait for a typed confirmation.</p>
        </div>
      </aside>
      <main className="main">
        <div className="row" style={{ marginBottom: 12 }}>
          <button className="btn-ghost menu" type="button" onClick={() => setOpen((value) => !value)}>Menu</button>
        </div>
        {me.mode === "simulate" && (
          <div className="banner warn">Simulator mode. This node is not talking to the lab. Devices with simulate turned off use real drivers.</div>
        )}
        {error && <div className="banner bad">{error}</div>}
        <Outlet context={{ me, setError } satisfies ShellContext} />
      </main>
    </div>
  )
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route element={<Shell />}>
        <Route path="/" element={<DashboardPage />} />
        <Route path="/backups" element={<BackupsPage />} />
        <Route path="/compliance" element={<CompliancePage />} />
        <Route path="/devices" element={<DevicesPage />} />
        <Route path="/jobs" element={<JobsPage />} />
        <Route path="/audit" element={<AuditPage />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}
