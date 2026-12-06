export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body && !headers.has("Content-Type")) headers.set("Content-Type", "application/json")
  const response = await fetch(path, { ...init, headers, credentials: "include" })
  if (!response.ok) {
    let detail = response.statusText
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === "string") detail = body.detail
      else if (body.detail) detail = JSON.stringify(body.detail)
    } catch {
      /* response had no JSON body */
    }
    throw new ApiError(response.status, detail)
  }
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

export function ago(value?: string | null): string {
  if (!value) return "never"
  const then = new Date(value).getTime()
  if (Number.isNaN(then)) return value
  const seconds = Math.max(0, (Date.now() - then) / 1000)
  if (seconds < 45) return "just now"
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`
  return `${Math.floor(seconds / 86400)}d ago`
}

export function shortHash(value?: string | null): string {
  if (!value) return "—"
  return value.slice(0, 12)
}

export function formatBytes(size: number): string {
  if (size < 1024) return `${size} B`
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`
  return `${(size / 1024 / 1024).toFixed(1)} MB`
}

export const TYPE_LABEL: Record<string, string> = {
  mikrotik: "MikroTik fabric",
  ad_dc: "AD domain controllers",
  technitium: "Technitium",
  unbound: "Unbound",
  linux: "Linux servers",
  proxmox: "Proxmox host",
  opnsense: "OPNsense",
}

export const TYPE_ORDER = ["mikrotik", "ad_dc", "technitium", "unbound", "linux", "proxmox", "opnsense"]

export const SCOPES: Record<string, { id: string; label: string; note: string }[]> = {
  mikrotik: [
    { id: "rsc", label: "RouterOS script", note: "Imports the export. Items added after the backup may remain. Safe mode rolls it back if the router stops answering." },
    { id: "binary", label: "Binary backup", note: "Loads the .backup and reboots the router. This is the full replace." },
  ],
  ad_dc: [
    { id: "gpo", label: "Group Policy", note: "Restore-GPO -All. It replicates. It does not touch system state." },
    { id: "dns", label: "AD DNS", note: "AD-integrated zones are a note, not a file drop. A healthy partner DC replicates them." },
    { id: "system_state", label: "System state", note: "Produces a DSRM runbook. Authoritative restore is never a button." },
  ],
  technitium: [
    { id: "settings", label: "Zones and DNS settings", note: "Uploads the zip. API tokens are left alone unless you explicitly restore auth config." },
  ],
  unbound: [
    { id: "config", label: "Configuration", note: "unbound-checkconf runs first. A failed probe query restores the previous tree and reloads." },
  ],
  linux: [
    { id: "config", label: "Host config", note: "Collected /etc, packages, and unit files. Restore stays a runbook; HCMS does not push it back." },
  ],
  proxmox: [
    { id: "config", label: "Host config", note: "Read-only copy of storage, interfaces, and datacenter.cfg. Restore is a runbook." },
  ],
  opnsense: [
    { id: "config", label: "config.xml", note: "Downloaded from the API. HCMS does not push it back. A tagged maintenance window keeps the pre-change and final copies." },
  ],
}
